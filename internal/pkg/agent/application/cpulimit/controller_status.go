// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"github.com/elastic/elastic-agent/pkg/limits"
)

// controllerStatus is what the latest recorded pass found, plus whether a result is pending.
type controllerStatus struct {
	last passResult
	// pending is true from a new request until a pass for it ends, and while a pass changes or removes the quota.
	pending bool
}

// startRequest marks a new request as pending and clears the old error. The quotas and the CPU count stay, because
// they describe the host.
func (s *controllerStatus) startRequest() {
	s.pending = true
	s.last.err, s.last.step, s.last.fix = nil, "", nil
}

// record stores a finished pass. The last CPU count stays when the pass did not read one.
func (s *controllerStatus) record(res passResult) {
	if res.logicalCPUs == 0 {
		res.logicalCPUs = s.last.logicalCPUs
	}
	s.last = res
	s.pending = false
}

// snapshot returns the Snapshot for req. A disabled Snapshot hides the stored values, because they can be old.
func (s controllerStatus) snapshot(req limits.CPULimit, mayRemove bool) Snapshot {
	snap := Snapshot{
		State:      s.state(req, mayRemove),
		Configured: req,
		TargetCPUs: s.target(req),
	}
	switch snap.State {
	case StateDisabled:
		return snap
	case StateDegraded:
		snap.Err = s.last.err
	case StateUnsupported:
		snap.Reason = s.last.unsupported().Reason
	}
	if req.Enabled() {
		snap.LogicalCPUs = s.last.logicalCPUs
	}
	snap.ActiveQuota, snap.EffectiveQuota = s.last.activeQuota, s.last.effectiveQuota
	return snap
}

// state returns the State for req. The order of the cases matters: a failure or an unsupported host stays shown while
// a pass for the same request runs.
func (s controllerStatus) state(req limits.CPULimit, mayRemove bool) State {
	switch {
	case !req.Enabled() && !mayRemove:
		return StateDisabled
	case s.last.failed():
		return StateDegraded
	case req.Enabled() && s.last.unsupported() != nil:
		return StateUnsupported
	case s.pending:
		return StatePending
	case !req.Enabled():
		return StateDisabled
	default:
		return StateApplied
	}
}

// target returns the CPUs that req asks for with the last logical CPU count. It is 0 without a cap, and while the count
// was never read.
func (s controllerStatus) target(req limits.CPULimit) float64 {
	if !req.Enabled() || s.last.logicalCPUs == 0 {
		return 0
	}
	return targetCPUs(req, s.last.logicalCPUs)
}
