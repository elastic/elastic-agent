// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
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

// Controller keeps the CPU quota of the collectors' group matching the latest requested CPU limit, and reports the
// state of the limit. A check reads the logical CPU count and the quota, sets the quota when it does not match the
// target, and reads it back. With the limit off, a check sets the quota to unlimited; it runs only after a limit was
// requested. A failed check is retried with a growing delay, and an applied limit is checked again every minute.
// A call to Set with a changed limit interrupts a running check and starts a new one. A call with the same limit starts
// no check and publishes nothing. A call with the limit off always closes Initialized.
// Set, Snapshot, Updates and Initialized are safe for concurrent use, also before Run and after it returns.
type Controller struct {
	log     *logger.Logger
	backend Backend
	// wakeCh holds at most one pending request for a check.
	wakeCh chan struct{}
	// running is true once Run has started.
	running atomic.Bool

	// mu guards status, retryDelay, cancelPass and published.
	mu sync.Mutex
	// status is the latest request, the latest recorded check result, and whether a newer result is pending.
	status controllerStatus
	// retryDelay is the current retry delay, or 0 when no failure is being retried.
	retryDelay time.Duration
	// cancelPass cancels the context of the running check. It is nil when no check runs.
	cancelPass context.CancelFunc
	// published is the last Snapshot sent on updatesCh, or the Snapshot of the initial status.
	published Snapshot

	// logged is the last recorded result that logTransition saw. It starts with StateDisabled, like the status. Only the
	// goroutine of Run uses it.
	logged loggedResult

	// updatesCh holds the newest unread Snapshot.
	updatesCh       chan Snapshot
	initializedCh   chan struct{}
	initializedOnce sync.Once
}

// loggedResult is the part of a recorded result that decides whether it is logged as new.
type loggedResult struct {
	state       State
	limit       limits.CPULimit
	targetCPUs  float64
	err, reason string
}

// NewController returns a Controller that changes the quota through backend.
func NewController(log *logger.Logger, backend Backend) *Controller {
	c := &Controller{
		log:           log,
		backend:       backend,
		wakeCh:        make(chan struct{}, 1),
		logged:        loggedResult{state: StateDisabled},
		updatesCh:     make(chan Snapshot, 1),
		initializedCh: make(chan struct{}),
	}
	c.published = c.status.snapshot()
	return c
}

// Set requests the CPU limit req. It does not wait for the quota to change. A call with the same limit starts no check
// and publishes nothing. A call with the limit off always closes Initialized.
func (c *Controller) Set(req limits.CPULimit) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The limit off closes Initialized, also when it was already off.
	if !req.Enabled() {
		c.markInitialized()
	}
	if req == c.status.req {
		return
	}

	// A changed limit interrupts the running check.
	if c.cancelPass != nil {
		c.cancelPass()
	}
	c.retryDelay = 0
	c.status.req = req
	if req.Enabled() {
		c.status.quotaMayBeSet = true
	}
	// The last result, with its error, stays until the check for req records its own.
	c.status.pending = c.status.quotaMayBeSet
	c.publishLocked()

	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

// Snapshot returns the current state of the CPU limit: the Snapshot last sent on Updates, or the initial one.
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.published
}

// Updates returns a channel that holds the newest Snapshot. A Snapshot is sent only when it differs from the one sent
// before. A newer Snapshot replaces an unread one. It is meant for one reader.
func (c *Controller) Updates() <-chan Snapshot {
	return c.updatesCh
}

// Initialized returns a channel that is closed after the first Set with the limit off, or after the first check that
// ends without a failure: the quota matches, the quota was set to unlimited, or the host is unsupported. Once closed,
// it stays closed.
func (c *Controller) Initialized() <-chan struct{} {
	return c.initializedCh
}

// Run keeps the quota matching the request until ctx is done. It leaves the quota as it is when it stops, because the
// components can still run: the owner calls Backend.Close after they stopped. It returns only after the current backend
// call returns. Call it once: a second call logs an error and returns at once.
func (c *Controller) Run(ctx context.Context) {
	if !c.running.CompareAndSwap(false, true) {
		c.log.Error("The CPU limit controller is already running")
		return
	}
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

// runPass runs one check for the latest request. It returns the delay before the next check, or 0 for none.
func (c *Controller) runPass(ctx context.Context) time.Duration {
	c.mu.Lock()
	req := c.status.req
	// appliedTarget is the target of the applied limit, or 0 when the state is not applied.
	var appliedTarget float64
	if c.published.State == StateApplied {
		appliedTarget = c.published.TargetCPUs
	}
	passCtx, cancel := context.WithCancel(ctx)
	c.cancelPass = cancel
	// This check handles the wakes sent before this point, so they do not start a second check of the same request.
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

	// A check with the limit off runs only after a limit was requested: Set starts no check for the limit off at start,
	// and a failed check is retried by the retry timer.
	if !req.Enabled() {
		return c.unlimitedPass(passCtx, req)
	}
	return c.limitPass(passCtx, req, appliedTarget)
}

// limitPass makes the quota match the limit req. ctx is the context of the check. appliedTarget is the target of the
// applied limit when the check started, or 0. It returns the delay before the next check, or 0 for none.
func (c *Controller) limitPass(ctx context.Context, req limits.CPULimit, appliedTarget float64) time.Duration {
	var res passResult
	// Read the logical CPU count.
	res.logicalCPUs, res.err = callBackend(ctx, "failed to read the logical CPU count", c.backend.LogicalCPUs)
	// A changed request or a stopping Run cancels ctx.
	if ctx.Err() != nil {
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

	// Read the quota. Stop here when it already matches. A stale check stops at startChange or finishPass.
	res.ins, res.err = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	if res.err != nil {
		return c.finishPass(ctx, req, res)
	}
	mismatchErr := res.ins.Active.mismatchErr(target)
	if mismatchErr == nil {
		return c.finishPass(ctx, req, res)
	}
	if !c.startChange(ctx) {
		return 0
	}

	// Set the quota. A quota that differs from the applied target gets a warning. A changed logical CPU count changes
	// the target, so it gets none.
	fields := []any{
		"percent", req.Percent(), "logical_cpus", res.logicalCPUs, "target_cpus", target, "mismatch", mismatchErr.Error(),
	}
	if appliedTarget > 0 && target == appliedTarget {
		c.log.Warnw("The CPU quota of the collectors' group differs from the CPU limit; setting it again", fields...)
	}
	_, applyErr := callBackend(ctx, "failed to change the CPU quota", func(ctx context.Context) (struct{}, error) {
		return struct{}{}, c.backend.Apply(ctx, target)
	})
	if applyErr != nil {
		c.log.Debugw("Failed to set the CPU quota of the collectors' group; reading it back",
			append(fields, "error.message", applyErr.Error())...)
	} else {
		c.log.Debugw("Set the CPU quota of the collectors' group to match the CPU limit", fields...)
	}
	// A changed request or a stopping Run cancels ctx.
	if ctx.Err() != nil {
		return 0
	}

	// Read the quota back.
	var inspectErr error
	res.ins, inspectErr = callBackend(ctx, "failed to inspect the CPU quota", c.backend.Inspect)
	res.err = readBackErr(applyErr, inspectErr, res.ins.Active.mismatchErr(target))
	return c.finishPass(ctx, req, res)
}

// unlimitedPass sets the quota to unlimited. ctx is the context of the check. It returns the delay before the next
// check, or 0 for none.
func (c *Controller) unlimitedPass(ctx context.Context, req limits.CPULimit) time.Duration {
	if !c.startChange(ctx) {
		return 0
	}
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

// startChange marks the check as pending before it changes the quota. It returns false when ctx is cancelled.
func (c *Controller) startChange(ctx context.Context) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Set cancels ctx while it holds c.mu, so a check that gets here is for the latest request.
	if ctx.Err() != nil {
		return false
	}
	c.status.pending = true
	c.publishLocked()
	return true
}

// finishPass records, publishes and logs res unless the check is stale, and returns the delay before the next check.
func (c *Controller) finishPass(ctx context.Context, req limits.CPULimit, res passResult) time.Duration {
	c.mu.Lock()
	// Set cancels ctx while it holds c.mu, so a result recorded here is for the latest request.
	if ctx.Err() != nil {
		c.mu.Unlock()
		return 0
	}

	// With the limit off, a check without a failure leaves the quota unlimited, or the host cannot have one.
	if !req.Enabled() && !res.failed() {
		c.status.quotaMayBeSet = false
	}
	c.status.record(res)
	c.publishLocked()
	var wait time.Duration
	if res.failed() {
		// A failed check needs a retry.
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
	snap := c.published
	c.mu.Unlock()

	c.logTransition(snap)
	return wait
}

// logTransition logs snap, a recorded result, when its state, limit, target, error text or reason differs from the
// last recorded result. A repeated failure is logged at debug.
func (c *Controller) logTransition(snap Snapshot) {
	cur := loggedResult{state: snap.State, limit: snap.Configured, targetCPUs: snap.TargetCPUs, reason: snap.Reason}
	if snap.Err != nil {
		cur.err = snap.Err.Error()
	}
	changed := cur != c.logged
	c.logged = cur

	switch {
	// A failure, new or repeated.
	case snap.State == StateDegraded:
		action := "Failed to enforce the CPU limit"
		if !snap.Configured.Enabled() {
			action = "Failed to set the CPU quota of the collectors' group to unlimited"
		}
		fields := []any{"percent", snap.Configured.Percent(), "target_cpus", snap.TargetCPUs, "error.message", cur.err}
		if changed {
			c.log.Warnw(action+", will retry", fields...)
		} else {
			c.log.Debugw(action+" again, will retry", fields...)
		}
	// Nothing changed.
	case !changed:
	// The host cannot enforce the requested limit.
	case snap.State == StateUnsupported:
		c.log.Infow("CPU limit is not supported on this host", "reason", snap.Reason)
	// The quota matches a new limit or a new target.
	case snap.State == StateApplied:
		c.log.Infow("The CPU quota of the collectors' group matches the CPU limit",
			"percent", snap.Configured.Percent(), "logical_cpus", snap.LogicalCPUs, "target_cpus", snap.TargetCPUs)
	// The quota was set to unlimited after a limit.
	case snap.State == StateDisabled:
		c.log.Info("The CPU quota of the collectors' group is unlimited because the CPU limit is off")
	}
}

// publishLocked sends the Snapshot of the status on updatesCh when it differs from the last published one.
func (c *Controller) publishLocked() {
	snap := c.status.snapshot()
	if snap.Equal(c.published) {
		return
	}
	c.published = snap
	select {
	case <-c.updatesCh:
	default:
	}
	c.updatesCh <- snap
}

func (c *Controller) markInitialized() {
	c.initializedOnce.Do(func() { close(c.initializedCh) })
}
