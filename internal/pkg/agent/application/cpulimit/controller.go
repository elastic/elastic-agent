// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/limits"
)

const (
	// retryMinDelay is the delay before the first retry. The delay doubles up to retryMaxDelay.
	retryMinDelay = 5 * time.Second
	retryMaxDelay = time.Minute
	// recheckInterval is the time between checks of an applied limit.
	recheckInterval = time.Minute
	// backendCallTimeout limits one backend call.
	backendCallTimeout = 30 * time.Second
)

// Controller keeps the CPU quota of the collectors' group matching the latest requested CPU limit. When the limit goes
// off after a limit was requested, it sets the quota to unlimited. Set, Snapshot, Updates and Initialized are safe for
// concurrent use, also before Run and after it returns.
type Controller struct {
	log     *logger.Logger
	backend Backend
	// wakeCh holds at most one pending request for a pass.
	wakeCh chan struct{}

	// mu guards gen, status and retryDelay.
	mu sync.Mutex
	// gen counts the changes of the requested limit. A pass is stale when gen changed or the context of Run is done.
	gen uint64
	// status is the latest request, the latest recorded pass result, and whether a newer result is pending.
	status controllerStatus
	// retryDelay is the current retry delay, or 0 when no failure is being retried.
	retryDelay time.Duration

	// updatesCh holds the newest unread Snapshot.
	updatesCh       chan Snapshot
	initializedCh   chan struct{}
	initializedOnce sync.Once
}

// NewController returns a Controller that changes the quota through backend.
func NewController(log *logger.Logger, backend Backend) *Controller {
	return &Controller{
		log:           log,
		backend:       backend,
		wakeCh:        make(chan struct{}, 1),
		updatesCh:     make(chan Snapshot, 1),
		initializedCh: make(chan struct{}),
	}
}

// Set requests the CPU limit req. It does not wait for the quota to change. Set with the same limit publishes a
// Snapshot and starts a check at once.
func (c *Controller) Set(req limits.CPULimit) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if req != c.status.req {
		c.gen++
		c.retryDelay = 0
		c.status.req = req
		// The last result, with its error, stays until the pass for req records its own.
		c.status.pending = true
	}
	if req.Enabled() {
		c.status.quotaMayBeSet = true
	}

	c.publishLocked()
	if !req.Enabled() {
		c.markInitialized()
	}

	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

// Snapshot returns the current state of the CPU limit.
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.snapshot()
}

// Updates returns a channel that holds the newest Snapshot. A newer Snapshot replaces an unread one. It is meant for one
// reader.
func (c *Controller) Updates() <-chan Snapshot {
	return c.updatesCh
}

// Initialized returns a channel that is closed after the first Set with the limit off, or after the first pass that
// ends without a failure: the quota matches or the host is unsupported. Once closed, it stays closed.
func (c *Controller) Initialized() <-chan struct{} {
	return c.initializedCh
}

// Run keeps the quota matching the request until ctx is done. It leaves the quota as it is when it stops. It returns
// only after the current backend call returns. Call it once.
func (c *Controller) Run(ctx context.Context) {
	var timerC <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wakeCh:
		case <-timerC:
		}
		// select picks any ready case, so a wake can win over a done ctx.
		if ctx.Err() != nil {
			return
		}
		timerC = nil
		if wait := c.runPass(ctx); wait > 0 {
			timerC = time.After(wait)
		}
	}
}

// runPass makes the quota match the latest request. It returns the delay before the next pass, or 0 for none.
func (c *Controller) runPass(ctx context.Context) time.Duration {
	c.mu.Lock()
	req, gen, quotaMayBeSet, prev := c.status.req, c.gen, c.status.quotaMayBeSet, c.status.last
	// This pass handles the wakes sent before this point, so they do not start a second check of the same request.
	select {
	case <-c.wakeCh:
	default:
	}
	c.mu.Unlock()

	switch {
	case !req.Enabled() && !quotaMayBeSet:
		// No limit was requested, so there is nothing to change.
		return 0
	case !req.Enabled():
		// A limit was requested before, so the quota is set to unlimited.
		return c.unlimitedPass(ctx, gen, req, prev)
	default:
		// A result recorded with the limit off tells nothing about the limit, for example about an unsupported host.
		if !prev.limitOn {
			prev = passResult{}
		}
		return c.limitPass(ctx, gen, req, prev)
	}
}

// limitPass makes the quota match the limit req. prev is the result recorded before the pass. It returns the delay
// before the next pass, or 0 for none.
func (c *Controller) limitPass(ctx context.Context, gen uint64, req limits.CPULimit, prev passResult) time.Duration {
	var res passResult
	// Read the CPU count.
	res.logicalCPUs, res.err = callBackend(ctx, "failed to read the logical CPU count", c.backend.LogicalCPUs)
	if res.err == nil && res.logicalCPUs < 1 {
		res.err = fmt.Errorf("failed to read the logical CPU count: got %d, expected at least 1", res.logicalCPUs)
		res.logicalCPUs = 0
	}
	if res.err != nil {
		return c.finishPass(ctx, gen, req, prev, res, false)
	}
	target := targetCPUs(req, res.logicalCPUs)
	// Stop when a newer request arrived.
	if !c.isLatest(ctx, gen) {
		return 0
	}

	// Read the quota. Stop here when it already matches.
	res.ins, res.err = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	if res.err != nil {
		return c.finishPass(ctx, gen, req, prev, res, false)
	}
	mismatchErr := res.ins.Active.mismatchErr(target)
	if mismatchErr == nil {
		return c.finishPass(ctx, gen, req, prev, res, false)
	}
	if !c.startChange(ctx, gen, &res.ins) {
		return 0
	}

	// Write the quota. A quota that matched this limit and was changed since is drift, and that is a warning. The check
	// tells drift apart from a changed CPU count, which also needs a write but leaves the quota as it was.
	fields := []any{
		"percent", req.Percent(), "logical_cpus", res.logicalCPUs, "target_cpus", target, "mismatch", mismatchErr.Error(),
	}
	if prev.matches(req) && res.ins.Active != prev.ins.Active {
		c.log.Warnw("The CPU quota of the collectors' group changed after the CPU limit was applied; setting it again",
			fields...)
	}
	_, applyErr := callBackend(ctx, "failed to change the CPU quota", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.Apply(ctx, target)
	})
	if applyErr == nil {
		c.log.Debugw("Set the CPU quota of the collectors' group to match the CPU limit", fields...)
	}
	if !c.isLatest(ctx, gen) {
		// finishPass drops the stale result and marks the recorded quota unknown.
		return c.finishPass(ctx, gen, req, prev, res, true)
	}

	// Read the quota again to check the result. The check decides, not the Apply error.
	var err error
	res.ins, err = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	if err == nil {
		err = res.ins.Active.mismatchErr(target)
	}
	switch {
	case err == nil:
		// The quota matches. An Apply error is only a warning.
		if applyErr != nil {
			c.log.Warnw("The CPU quota of the collectors' group matches the CPU limit, but the change returned an error",
				"percent", req.Percent(), "target_cpus", target, "error.message", applyErr.Error())
		}
	case applyErr != nil:
		// Apply and the check both failed. Keep both errors.
		res.err = fmt.Errorf("%w; %w", applyErr, err)
	default:
		// Apply returned no error, but the quota does not match.
		res.err = err
	}
	return c.finishPass(ctx, gen, req, prev, res, true)
}

// unlimitedPass sets the quota to unlimited. prev is the result recorded before the pass. It returns the delay before
// the next pass, or 0 for none.
func (c *Controller) unlimitedPass(ctx context.Context, gen uint64, req limits.CPULimit, prev passResult) time.Duration {
	if !c.startChange(ctx, gen, nil) {
		return 0
	}
	var res passResult
	_, res.err = callBackend(ctx, "failed to set the CPU quota to unlimited", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.SetUnlimited(ctx)
	})
	switch {
	case res.err == nil:
		c.log.Debug("Set the CPU quota of the collectors' group to unlimited because the CPU limit is off")
		c.recordUnlimited(true)
	case res.unsupported() != nil:
		// The host cannot enforce a limit, so there is no quota to set to unlimited.
		c.recordUnlimited(false)
	}
	return c.finishPass(ctx, gen, req, prev, res, true)
}

// callBackend runs one backend call with a timeout and adds msg to its error.
func callBackend[T any](ctx context.Context, msg string, call func(context.Context) (T, error)) (T, error) {
	callCtx, cancel := context.WithTimeout(ctx, backendCallTimeout)
	defer cancel()
	v, err := call(callCtx)
	if err != nil {
		var zero T
		return zero, fmt.Errorf("%s: %w", msg, err)
	}
	return v, nil
}

// isLatest reports whether the pass of gen is not stale.
func (c *Controller) isLatest(ctx context.Context, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isLatestLocked(ctx, gen)
}

// isLatestLocked reports whether the pass of gen is not stale. c.mu must be held.
func (c *Controller) isLatestLocked(ctx context.Context, gen uint64) bool {
	return ctx.Err() == nil && gen == c.gen
}

// startChange marks the pass as pending before it changes the quota. When no result was pending, it also shows ins,
// the quota just read, unless ins is nil. It returns false when the pass is stale.
func (c *Controller) startChange(ctx context.Context, gen uint64, ins *Inspection) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.isLatestLocked(ctx, gen) {
		return false
	}
	if !c.status.pending {
		c.status.pending = true
		if ins != nil {
			c.status.last.ins = *ins
		}
		c.publishLocked()
	}
	return true
}

// recordUnlimited records that the quota is unlimited, or that the host is unsupported, also when the pass became
// stale. unlimited is true when SetUnlimited succeeded.
func (c *Controller) recordUnlimited(unlimited bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A limit requested during the call may still need an unlimited quota later.
	if c.status.req.Enabled() {
		return
	}
	c.status.quotaMayBeSet = false
	// The quota is unlimited, so an older failure is fixed and a later request does not show it.
	if unlimited {
		c.status.last.err = nil
	}
	c.publishLocked()
}

// finishPass records, publishes and logs res unless the pass is stale, and returns the delay before the next pass.
// req and prev are the request and the result recorded when the pass started. changedQuota tells that the pass called
// Apply or SetUnlimited.
func (c *Controller) finishPass(
	ctx context.Context, gen uint64, req limits.CPULimit, prev, res passResult, changedQuota bool,
) time.Duration {
	c.mu.Lock()
	if !c.isLatestLocked(ctx, gen) {
		// A pass for an older request that changed the quota makes the recorded quota unknown, so the next pass does
		// not take that change for one made by someone else. A stopping Run records nothing.
		if changedQuota && ctx.Err() == nil {
			c.status.last.ins = Inspection{}
			c.publishLocked()
		}
		c.mu.Unlock()
		return 0
	}

	res.limitOn = req.Enabled()
	c.status.record(res)
	c.publishLocked()
	var wait time.Duration
	if res.failed() {
		// A failed pass needs a retry.
		c.retryDelay = min(max(2*c.retryDelay, retryMinDelay), retryMaxDelay)
		wait = c.retryDelay
	} else {
		c.markInitialized()
		c.retryDelay = 0
		// An applied limit needs regular checks.
		if req.Enabled() && res.unsupported() == nil {
			wait = recheckInterval
		}
	}
	// The log shows the result as recorded, with the last CPU count.
	recorded := c.status.last
	c.mu.Unlock()

	recorded.logChange(c.log, req, prev)
	return wait
}

// publishLocked sends the current Snapshot on updatesCh.
func (c *Controller) publishLocked() {
	select {
	case <-c.updatesCh:
	default:
	}
	c.updatesCh <- c.status.snapshot()
}

func (c *Controller) markInitialized() {
	c.initializedOnce.Do(func() { close(c.initializedCh) })
}
