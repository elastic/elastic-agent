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
// off after a limit was requested, it sets the quota to unlimited.
type Controller struct {
	log     *logger.Logger
	backend Backend
	// wakeCh holds at most one pending request for a pass.
	wakeCh chan struct{}

	// mu guards limitRequested, req, gen, status and retryDelay.
	mu sync.Mutex
	// limitRequested is true from a request for a limit until the quota is set to unlimited with no limit requested.
	limitRequested bool

	// req is the latest requested limit. The zero value means no limit.
	req limits.CPULimit
	// gen counts the changes of req. A pass is stale when gen changed or the context of Run is done.
	gen    uint64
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

// Set requests the CPU limit req. It does not wait for the quota to change.
func (c *Controller) Set(req limits.CPULimit) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if req != c.req {
		c.gen++
		c.retryDelay = 0
		c.req = req
		// The last result, with its error, stays until the pass for req records its own.
		c.status.pending = true
	}
	if req.Enabled() {
		c.limitRequested = true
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
	return c.status.snapshot(c.req, c.limitRequested)
}

// Updates returns a channel that holds the newest Snapshot. A newer Snapshot replaces an unread one. It is meant for one
// reader.
func (c *Controller) Updates() <-chan Snapshot {
	return c.updatesCh
}

// Initialized returns a channel that is closed when the limit is first off, confirmed, or unsupported. Until then a
// failing limit leaves it open. Once closed, it stays closed.
func (c *Controller) Initialized() <-chan struct{} {
	return c.initializedCh
}

// Run keeps the quota matching the request until ctx is done. It leaves the quota as it is when it stops. Call it once.
func (c *Controller) Run(ctx context.Context) {
	var timerC <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wakeCh:
		case <-timerC:
		}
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
	req, gen, limitRequested, prev := c.req, c.gen, c.limitRequested, c.status.last
	// This pass handles the wakes sent before this point.
	select {
	case <-c.wakeCh:
	default:
	}
	c.mu.Unlock()

	switch {
	case !req.Enabled() && !limitRequested:
		// No limit was requested, so there is nothing to change.
		return 0
	case !req.Enabled():
		// A limit was requested before, so the quota is set to unlimited.
		return c.unlimitedPass(ctx, gen)
	default:
		return c.limitPass(ctx, req, prev, gen)
	}
}

// limitPass makes the quota match the limit req. prev is the result recorded before the pass. It returns the delay
// before the next pass, or 0 for none.
func (c *Controller) limitPass(ctx context.Context, req limits.CPULimit, prev passResult, gen uint64) time.Duration {
	var res passResult
	// Read the CPU count.
	res.logicalCPUs, res.err = callBackend(ctx, "failed to read the logical CPU count", c.backend.LogicalCPUs)
	if res.err == nil && res.logicalCPUs < 1 {
		res.err = fmt.Errorf("invalid logical CPU count %d", res.logicalCPUs)
		res.logicalCPUs = 0
	}
	if res.err != nil {
		return c.finishPass(ctx, gen, res, false)
	}
	target := targetCPUs(req, res.logicalCPUs)
	if !c.isCurrent(ctx, gen) {
		return 0
	}

	// Read the quota. Stop here when it already matches.
	ins, err := callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	res.activeQuota, res.effectiveQuota = ins.Active, ins.Effective
	if err != nil {
		res.err = err
		return c.finishPass(ctx, gen, res, false)
	}
	mismatchErr := ins.Active.mismatchErr(target)
	if mismatchErr == nil {
		return c.finishPass(ctx, gen, res, false)
	}
	if !c.startChange(ctx, gen) {
		return 0
	}

	// Write the quota. A quota that matched this request before and changed since is set again, and that is a warning.
	_, applyErr := callBackend(ctx, "failed to change the CPU quota", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.Apply(ctx, target)
	})
	if applyErr == nil {
		fields := []any{
			"percent", req.Percent(), "logical_cpus", res.logicalCPUs, "target_cpus", target, "mismatch", mismatchErr.Error(),
		}
		if prev.matches(req) && ins.Active != prev.activeQuota {
			c.log.Warnw("The CPU quota of the collectors' group changed after the CPU limit was applied; asked to set it again",
				fields...)
		} else {
			c.log.Infow("Asked to set the CPU quota of the collectors' group to the CPU limit", fields...)
		}
	}
	if !c.isCurrent(ctx, gen) {
		// finishPass drops the stale result and marks the recorded quota unknown.
		return c.finishPass(ctx, gen, res, true)
	}

	// Read the quota again to check the result.
	ins, err = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	res.activeQuota, res.effectiveQuota = ins.Active, ins.Effective
	if err == nil {
		err = ins.Active.mismatchErr(target)
	}
	// The check decides: a matching quota is applied whatever Apply returned.
	switch {
	case err == nil:
		// Apply failed, but the quota is right.
		if applyErr != nil {
			c.log.Warnw("The CPU quota is as expected although the change failed", "error.message", applyErr.Error())
		}
	case applyErr != nil:
		res.err = fmt.Errorf("%w; %w", applyErr, err)
	default:
		res.err = err
	}
	return c.finishPass(ctx, gen, res, true)
}

// unlimitedPass sets the quota to unlimited. It returns the delay before the next pass, or 0 for none.
func (c *Controller) unlimitedPass(ctx context.Context, gen uint64) time.Duration {
	if !c.startChange(ctx, gen) {
		return 0
	}
	var res passResult
	_, res.err = callBackend(ctx, "failed to set the CPU quota to unlimited", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.SetUnlimited(ctx)
	})
	switch {
	case res.err == nil:
		c.log.Info("Asked to set the CPU quota of the collectors' group to unlimited because the CPU limit is off")
		c.recordUnlimited()
	case res.unsupported() != nil:
		// The host cannot enforce a limit, so there is no quota to set to unlimited.
		c.recordUnlimited()
	}
	return c.finishPass(ctx, gen, res, false)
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

// isCurrent reports whether the pass of gen is not stale.
func (c *Controller) isCurrent(ctx context.Context, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ctx.Err() == nil && gen == c.gen
}

// startChange marks the pass as pending before it changes the quota. It returns false when the pass is stale.
func (c *Controller) startChange(ctx context.Context, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || gen != c.gen {
		return false
	}
	c.status.pending = true
	c.publishLocked()
	return true
}

// recordUnlimited records that the quota was set to unlimited, also when the pass became stale. The recorded quota
// becomes unknown, because the next pass reads it again.
func (c *Controller) recordUnlimited() {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A limit requested during the write may still need an unlimited quota later.
	if !c.req.Enabled() {
		c.limitRequested = false
	}
	c.status.last.activeQuota, c.status.last.effectiveQuota = Quota{}, Quota{}
	c.publishLocked()
}

// finishPass records and logs res unless the pass is stale, and returns the delay before the next pass. wrote tells
// that the pass called Apply.
func (c *Controller) finishPass(ctx context.Context, gen uint64, res passResult, wrote bool) time.Duration {
	req, prev, wait, current := c.recordPass(ctx, gen, res, wrote)
	if current {
		res.logChange(c.log, req, prev)
	}
	return wait
}

// recordPass records and publishes res unless the pass is stale. It also returns the result recorded before res.
func (c *Controller) recordPass(
	ctx context.Context, gen uint64, res passResult, wrote bool,
) (req limits.CPULimit, prev passResult, wait time.Duration, current bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil {
		return limits.CPULimit{}, passResult{}, 0, false
	}
	// Ignore a stale result. When the stale pass wrote a quota, the recorded quota becomes unknown, so the next pass
	// does not take that write for a change made by someone else.
	if gen != c.gen {
		if wrote {
			c.status.last.activeQuota, c.status.last.effectiveQuota = Quota{}, Quota{}
			c.publishLocked()
		}
		return limits.CPULimit{}, passResult{}, 0, false
	}

	req, prev = c.req, c.status.last
	c.status.record(res)
	c.publishLocked()
	// A failed pass needs a retry.
	if res.failed() {
		c.retryDelay = min(max(2*c.retryDelay, retryMinDelay), retryMaxDelay)
		return req, prev, c.retryDelay, true
	}

	c.markInitialized()
	c.retryDelay = 0
	// An applied limit needs regular checks.
	if req.Enabled() && res.unsupported() == nil {
		return req, prev, recheckInterval, true
	}
	return req, prev, 0, true
}

// publishLocked sends the current Snapshot on updatesCh.
func (c *Controller) publishLocked() {
	select {
	case <-c.updatesCh:
	default:
	}
	c.updatesCh <- c.status.snapshot(c.req, c.limitRequested)
}

func (c *Controller) markInitialized() {
	c.initializedOnce.Do(func() { close(c.initializedCh) })
}
