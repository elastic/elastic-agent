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
	// recheckInterval is the time between checks of an applied cap.
	recheckInterval = time.Minute
	// backendCallTimeout limits one backend call.
	backendCallTimeout = 30 * time.Second
	// stopRemoveTimeout limits the quota removal when Run stops.
	stopRemoveTimeout = 5 * time.Second
)

// Controller keeps the CPU quota of the Agent matching the latest requested CPU limit. It removes the quota when the
// cap goes off or Run stops, but only if a pass has seen or written one.
type Controller struct {
	log     *logger.Logger
	backend Backend
	// wakeCh holds at most one pending request for a pass.
	wakeCh chan struct{}

	// mu guards mayRemove, req, gen, status and retryDelay.
	mu sync.Mutex
	// mayRemove is true when a quota may exist: a pass has seen or written one, and no removal has succeeded since.
	mayRemove bool

	// req is the latest requested limit. The zero value means no cap.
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
		c.status.startRequest()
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

// Snapshot returns the current state of the CPU cap.
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status.snapshot(c.req, c.mayRemove)
}

// Updates returns a channel that holds the newest Snapshot. A newer Snapshot replaces an unread one. It is meant for one
// reader.
func (c *Controller) Updates() <-chan Snapshot {
	return c.updatesCh
}

// Initialized returns a channel that is closed when the cap is first off, confirmed, or unsupported. Until then a failing
// cap leaves it open. Once closed, it stays closed.
func (c *Controller) Initialized() <-chan struct{} {
	return c.initializedCh
}

// Run keeps the quota matching the request until ctx is done, then removes the quota. Call it once.
func (c *Controller) Run(ctx context.Context) {
	defer c.cleanupOnStop()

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
	req, gen, mayRemove := c.req, c.gen, c.mayRemove
	// This pass handles the wakes sent before this point.
	select {
	case <-c.wakeCh:
	default:
	}
	c.mu.Unlock()

	switch {
	case !req.Enabled() && !mayRemove:
		return 0
	case !req.Enabled():
		return c.removePass(ctx, gen)
	default:
		return c.capPass(ctx, req, gen)
	}
}

// capPass makes the quota match the cap req. It returns the delay before the next pass, or 0 for none.
func (c *Controller) capPass(ctx context.Context, req limits.CPULimit, gen uint64) time.Duration {
	var res passResult
	// Read the CPU count.
	res.logicalCPUs, res.err = c.callLogicalCPUs(ctx)
	if res.err != nil {
		res.step = stepCPUs
		return c.finishPass(ctx, gen, res)
	}
	target := targetCPUs(req, res.logicalCPUs)
	if !c.isCurrent(ctx, gen) {
		return 0
	}

	// Read the quota. Stop here when it already matches.
	ins, err := c.callInspect(ctx)
	res.activeQuota, res.effectiveQuota = ins.Active, ins.Effective
	if err != nil {
		res.err, res.step = err, stepInspect
		return c.finishPass(ctx, gen, res)
	}
	if ins.Active.Kind == QuotaSet {
		c.markMayRemove()
	}
	mismatchErr := ins.Active.mismatchErr(target)
	if mismatchErr == nil {
		return c.finishPass(ctx, gen, res)
	}
	if !c.startChange(ctx, gen) {
		return 0
	}

	// Write the quota.
	applyErr := c.callApply(ctx, target)
	// An unsupported Apply wrote nothing, so it does not make a quota removable.
	if asUnsupported(applyErr) == nil {
		c.markMayRemove()
	}
	if applyErr == nil {
		c.log.Infow("Asked to set the CPU quota of the Agent",
			"percent", req.Percent(), "logical_cpus", res.logicalCPUs, "target_cpus", target, "mismatch", mismatchErr.Error())
	}
	if !c.isCurrent(ctx, gen) {
		return 0
	}

	// Read the quota again to check the result.
	ins, err = c.callInspect(ctx)
	res.activeQuota, res.effectiveQuota = ins.Active, ins.Effective
	if err == nil {
		err = ins.Active.mismatchErr(target)
	}
	// The check decides: a matching quota is applied whatever Apply returned.
	switch {
	case err == nil:
		res.fix = &quotaFix{applyErr: applyErr}
	case applyErr != nil:
		res.err, res.step = fmt.Errorf("%w; %w", applyErr, err), stepApply
	default:
		res.err, res.step = err, stepVerify
	}
	return c.finishPass(ctx, gen, res)
}

// removePass removes the quota. It returns the delay before the next pass, or 0 for none.
func (c *Controller) removePass(ctx context.Context, gen uint64) time.Duration {
	if !c.startChange(ctx, gen) {
		return 0
	}
	var res passResult
	err := c.callRemove(ctx)
	if unsupported := asUnsupported(err); unsupported != nil {
		// A quota may still exist, so this is a failure.
		err = fmt.Errorf("the CPU quota cannot be removed on this host: %s", unsupported.Reason)
	}
	if err == nil {
		c.log.Info("Asked to remove the CPU quota of the Agent because the CPU limit is off")
		c.recordRemoval()
	} else {
		res.err, res.step = err, stepRemove
	}
	return c.finishPass(ctx, gen, res)
}

func (c *Controller) callApply(ctx context.Context, cpus float64) error {
	callCtx, cancel := context.WithTimeout(ctx, backendCallTimeout)
	defer cancel()
	if err := c.backend.Apply(callCtx, cpus); err != nil {
		return fmt.Errorf("failed to change the CPU quota: %w", err)
	}
	return nil
}

func (c *Controller) callLogicalCPUs(ctx context.Context) (int, error) {
	callCtx, cancel := context.WithTimeout(ctx, backendCallTimeout)
	defer cancel()
	logicalCPUs, err := c.backend.LogicalCPUs(callCtx)
	if err != nil {
		return 0, fmt.Errorf("failed to read the logical CPU count: %w", err)
	}
	if logicalCPUs < 1 {
		return 0, fmt.Errorf("invalid logical CPU count %d", logicalCPUs)
	}
	return logicalCPUs, nil
}

func (c *Controller) callRemove(ctx context.Context) error {
	callCtx, cancel := context.WithTimeout(ctx, backendCallTimeout)
	defer cancel()
	if err := c.backend.Remove(callCtx); err != nil {
		return fmt.Errorf("failed to remove the CPU quota: %w", err)
	}
	return nil
}

// callInspect calls Backend.Inspect and rejects an invalid Active quota.
func (c *Controller) callInspect(ctx context.Context) (Inspection, error) {
	callCtx, cancel := context.WithTimeout(ctx, backendCallTimeout)
	defer cancel()
	ins, err := c.backend.Inspect(callCtx)
	if err != nil {
		return Inspection{}, fmt.Errorf("failed to inspect the CPU quota: %w", err)
	}
	if ins.Active.Kind != QuotaNone && ins.Active.Kind != QuotaSet {
		return Inspection{}, fmt.Errorf("failed to inspect the CPU quota: invalid kind %q", ins.Active.Kind.Name())
	}
	if !ins.Active.validCPUs() {
		return Inspection{}, fmt.Errorf("failed to inspect the CPU quota: invalid number of CPUs %v", ins.Active.CPUs)
	}
	if (ins.Effective.Kind != QuotaNone && ins.Effective.Kind != QuotaSet) || !ins.Effective.validCPUs() {
		// The effective quota is only shown, so a bad value is not a failure.
		ins.Effective = Quota{}
	}
	return ins, nil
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

// markMayRemove records that a quota may exist, and publishes the snapshot when that is new.
func (c *Controller) markMayRemove() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mayRemove {
		c.mayRemove = true
		c.publishLocked()
	}
}

// recordRemoval records that the quota is removed.
func (c *Controller) recordRemoval() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mayRemove = false
	c.status.last.activeQuota, c.status.last.effectiveQuota = Quota{}, Quota{}
	c.publishLocked()
}

// cleanupOnStop removes the quota when Run stops.
func (c *Controller) cleanupOnStop() {
	c.mu.Lock()
	mayRemove := c.mayRemove
	c.mu.Unlock()
	if !mayRemove {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopRemoveTimeout)
	defer cancel()
	// A quota may still exist, so an UnsupportedError is a failure.
	if err := c.callRemove(ctx); err != nil {
		c.log.Warnw("Failed to remove the CPU quota when stopping", "error.message", err.Error())
		return
	}
	c.log.Info("Asked to remove the CPU quota of the Agent because the Agent stops")

	c.mu.Lock()
	defer c.mu.Unlock()
	c.mayRemove = false
	// With a cap still requested, the Snapshot keeps the quotas that the last pass read.
	if !c.req.Enabled() {
		c.status.record(passResult{})
		c.publishLocked()
	}
}

// finishPass records and logs res unless the pass is stale, and returns the delay before the next pass.
func (c *Controller) finishPass(ctx context.Context, gen uint64, res passResult) time.Duration {
	req, prev, wait, current := c.recordPass(ctx, gen, res)
	if current {
		res.logChange(c.log, req, prev)
	}
	return wait
}

// recordPass records and publishes res unless the pass is stale. It also returns the result recorded before res.
func (c *Controller) recordPass(
	ctx context.Context, gen uint64, res passResult,
) (req limits.CPULimit, prev passResult, wait time.Duration, current bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Ignore a stale result.
	if ctx.Err() != nil || gen != c.gen {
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
	// An applied cap needs regular checks.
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
	c.updatesCh <- c.status.snapshot(c.req, c.mayRemove)
}

func (c *Controller) markInitialized() {
	c.initializedOnce.Do(func() { close(c.initializedCh) })
}
