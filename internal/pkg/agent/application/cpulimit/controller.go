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
// off after a limit was requested, it sets the quota to unlimited. Set ignores a call with the same limit; a changed
// limit interrupts a running pass. Set, Snapshot, Updates and Initialized are safe for concurrent use, also before Run
// and after it returns.
type Controller struct {
	log     *logger.Logger
	backend Backend
	// wakeCh holds at most one pending request for a pass.
	wakeCh chan struct{}

	// mu guards status, retryDelay and cancelPass.
	mu sync.Mutex
	// status is the latest request, the latest recorded pass result, and whether a newer result is pending.
	status controllerStatus
	// retryDelay is the current retry delay, or 0 when no failure is being retried.
	retryDelay time.Duration
	// cancelPass cancels the context of the running pass. It is nil when no pass runs.
	cancelPass context.CancelFunc

	// lastWritten is the quota of the last Apply call. It is unknown before the first call, after a SetUnlimited call,
	// and after a write that the check after it did not confirm. Only the pass goroutine uses it.
	lastWritten Quota
	// logged is the last recorded result that logTransition saw. Only the pass goroutine uses it.
	logged loggedResult

	// updatesCh holds the newest unread Snapshot.
	updatesCh       chan Snapshot
	initializedCh   chan struct{}
	initializedOnce sync.Once
}

// loggedResult is the part of a recorded result that decides whether it is logged as new.
type loggedResult struct {
	state       State
	err, reason string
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

// Set requests the CPU limit req. It does not wait for the quota to change. A call with the same limit changes
// nothing.
func (c *Controller) Set(req limits.CPULimit) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The limit off opens Initialized, also when it was already off.
	if !req.Enabled() {
		c.markInitialized()
	}
	if req == c.status.req {
		return
	}

	// A changed limit interrupts the running pass.
	if c.cancelPass != nil {
		c.cancelPass()
	}
	c.retryDelay = 0
	c.status.req = req
	// The last result, with its error, stays until the pass for req records its own.
	c.status.pending = true
	if req.Enabled() {
		c.status.quotaMayBeSet = true
	}
	c.publishLocked()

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
	req, quotaMayBeSet := c.status.req, c.status.quotaMayBeSet
	passCtx, cancel := context.WithCancel(ctx)
	c.cancelPass = cancel
	// This pass handles the wakes sent before this point, so they do not start a second check of the same request.
	select {
	case <-c.wakeCh:
	default:
	}
	c.mu.Unlock()
	defer cancel()
	defer func() {
		c.mu.Lock()
		c.cancelPass = nil
		c.mu.Unlock()
	}()

	switch {
	case !req.Enabled() && !quotaMayBeSet:
		// No limit was requested, so there is nothing to change.
		return 0
	case !req.Enabled():
		// A limit was requested before, so the quota is set to unlimited.
		return c.unlimitedPass(passCtx, req)
	default:
		return c.limitPass(passCtx, req)
	}
}

// limitPass makes the quota match the limit req. ctx is the context of the pass. It returns the delay before the next
// pass, or 0 for none.
func (c *Controller) limitPass(ctx context.Context, req limits.CPULimit) time.Duration {
	var res passResult
	// Read the CPU count.
	res.logicalCPUs, res.err = callBackend(ctx, "failed to read the logical CPU count", c.backend.LogicalCPUs)
	if c.stale(ctx, req) {
		return 0
	}
	if res.err == nil && res.logicalCPUs < 1 {
		res.err = fmt.Errorf("failed to read the logical CPU count: got %d, expected at least 1", res.logicalCPUs)
		res.logicalCPUs = 0
	}
	if res.err != nil {
		return c.finishPass(ctx, req, res)
	}
	target := targetCPUs(req, res.logicalCPUs)

	// Read the quota. Stop here when it already matches. startChange and finishPass drop the result of a stale pass.
	res.ins, res.err = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	if res.err != nil {
		return c.finishPass(ctx, req, res)
	}
	mismatchErr := res.ins.Active.mismatchErr(target)
	if mismatchErr == nil {
		return c.finishPass(ctx, req, res)
	}
	if !c.startChange(ctx, req) {
		return 0
	}

	// Write the quota. A quota that differs from the last written one was changed by someone else.
	fields := []any{
		"percent", req.Percent(), "logical_cpus", res.logicalCPUs, "target_cpus", target, "mismatch", mismatchErr.Error(),
	}
	if c.drifted(res.ins.Active) {
		c.log.Warnw("The CPU quota of the collectors' group changed after the CPU limit was applied; setting it again",
			fields...)
	}
	// An interrupted Apply may have changed the quota, so lastWritten is set before the call.
	c.lastWritten = Quota{Kind: QuotaSet, CPUs: target}
	_, applyErr := callBackend(ctx, "failed to change the CPU quota", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.Apply(ctx, target)
	})
	if applyErr == nil {
		c.log.Debugw("Set the CPU quota of the collectors' group to match the CPU limit", fields...)
	}
	if c.stale(ctx, req) {
		return 0
	}

	// Read the quota again to check the result. The check decides, not the Apply error.
	var err error
	res.ins, err = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	if err == nil {
		err = res.ins.Active.mismatchErr(target)
	}
	if err != nil {
		// The write is not confirmed, so a different quota in the next pass is not a change made by someone else.
		c.lastWritten = Quota{}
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
	return c.finishPass(ctx, req, res)
}

// unlimitedPass sets the quota to unlimited. ctx is the context of the pass. It returns the delay before the next pass,
// or 0 for none.
func (c *Controller) unlimitedPass(ctx context.Context, req limits.CPULimit) time.Duration {
	if !c.startChange(ctx, req) {
		return 0
	}
	c.lastWritten = Quota{}
	var res passResult
	_, res.err = callBackend(ctx, "failed to set the CPU quota to unlimited", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.SetUnlimited(ctx)
	})
	if res.err == nil {
		c.log.Debug("Set the CPU quota of the collectors' group to unlimited because the CPU limit is off")
	}
	return c.finishPass(ctx, req, res)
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

// drifted reports whether active, a quota read before a write, differs from the last written quota.
func (c *Controller) drifted(active Quota) bool {
	return c.lastWritten.Kind == QuotaSet && active.mismatchErr(c.lastWritten.CPUs) != nil
}

// stale reports whether the pass for req with the context passCtx must stop without recording its result.
func (c *Controller) stale(passCtx context.Context, req limits.CPULimit) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.staleLocked(passCtx, req)
}

// staleLocked is stale for callers that hold c.mu.
func (c *Controller) staleLocked(passCtx context.Context, req limits.CPULimit) bool {
	// A changed request cancels passCtx; the value check also covers a backend that was not cancelled.
	return passCtx.Err() != nil || c.status.req != req
}

// startChange marks the pass as pending before it changes the quota, and publishes when no result was pending. It
// returns false when the pass is stale.
func (c *Controller) startChange(ctx context.Context, req limits.CPULimit) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.staleLocked(ctx, req) {
		return false
	}
	if !c.status.pending {
		c.status.pending = true
		c.publishLocked()
	}
	return true
}

// finishPass records, publishes and logs res unless the pass is stale, and returns the delay before the next pass.
func (c *Controller) finishPass(ctx context.Context, req limits.CPULimit, res passResult) time.Duration {
	c.mu.Lock()
	if c.staleLocked(ctx, req) {
		c.mu.Unlock()
		return 0
	}

	// With the limit off, the quota is unlimited now, or the host cannot have one.
	if !req.Enabled() && !res.failed() {
		c.status.quotaMayBeSet = false
	}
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
	snap := c.status.snapshot()
	c.mu.Unlock()

	c.logTransition(snap)
	return wait
}

// logTransition logs snap, a recorded result, when its state, error text or reason differs from the last recorded
// result. A repeated failure is logged at debug.
func (c *Controller) logTransition(snap Snapshot) {
	cur := loggedResult{state: snap.State, reason: snap.Reason}
	if snap.Err != nil {
		cur.err = snap.Err.Error()
	}
	repeated := cur == c.logged
	c.logged = cur

	action := "Failed to enforce the CPU limit"
	if !snap.Configured.Enabled() {
		action = "Failed to set the CPU quota of the collectors' group to unlimited"
	}
	failureFields := []any{"percent", snap.Configured.Percent(), "target_cpus", snap.TargetCPUs, "error.message", cur.err}
	switch {
	// The same failure again.
	case repeated && snap.State == StateDegraded:
		c.log.Debugw(action+" again, will retry", failureFields...)
	// Nothing changed.
	case repeated:
	// A new failure.
	case snap.State == StateDegraded:
		c.log.Warnw(action+", will retry", failureFields...)
	// The host cannot enforce the requested limit.
	case snap.State == StateUnsupported:
		c.log.Infow("CPU limit enforcement is not supported on this host", "reason", snap.Reason)
	// The quota matches the limit.
	case snap.State == StateApplied:
		c.log.Infow("The CPU quota of the collectors' group matches the CPU limit",
			"percent", snap.Configured.Percent(), "logical_cpus", snap.LogicalCPUs, "target_cpus", snap.TargetCPUs)
	}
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
