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

// record stores a finished pass. The last CPU count stays when the pass did not read one.
func (s *controllerStatus) record(res passResult) {
	if res.logicalCPUs == 0 {
		res.logicalCPUs = s.last.logicalCPUs
	}
	s.last = res
	s.pending = false
}

// snapshot returns the Snapshot for req. A disabled Snapshot hides the stored values, because they can be old.
func (s controllerStatus) snapshot(req limits.CPULimit, limitRequested bool) Snapshot {
	snap := Snapshot{
		State:      s.state(req, limitRequested),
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

// state returns the State for req. The first matching case decides: a failure or an unsupported host stays shown while
// a pass runs, also a pass for a new request.
func (s controllerStatus) state(req limits.CPULimit, limitRequested bool) State {
	switch {
	case !req.Enabled() && !limitRequested:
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

// target returns the CPUs that req asks for with the last logical CPU count. It is 0 without a limit, and while the
// count was never read.
func (s controllerStatus) target(req limits.CPULimit) float64 {
	if !req.Enabled() || s.last.logicalCPUs == 0 {
		return 0
	}
	return targetCPUs(req, s.last.logicalCPUs)
}
