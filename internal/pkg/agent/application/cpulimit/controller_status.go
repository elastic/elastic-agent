// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"github.com/elastic/elastic-agent/pkg/limits"
)

// controllerStatus is the latest request, the latest recorded pass result, and whether a newer result is pending.
type controllerStatus struct {
	// req is the latest requested limit. The zero value means no limit.
	req limits.CPULimit
	// quotaMayBeSet is true from a request for a limit until the quota is set to unlimited, or the host is
	// unsupported, while no limit is requested.
	quotaMayBeSet bool
	last          passResult
	// pending is true from a changed request until a pass for it records a result, and while a pass changes the quota.
	// It stays false for the limit off when no quota may be set, because no pass is needed.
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

// snapshot returns the Snapshot of the status. A disabled Snapshot hides the stored values, because they can be old.
func (s controllerStatus) snapshot() Snapshot {
	snap := Snapshot{State: s.state(), Configured: s.req}
	switch snap.State {
	case StateDisabled:
		return snap
	case StateDegraded:
		snap.Err = s.last.err
	case StateUnsupported:
		snap.Reason = s.last.unsupported().Reason
	}
	// The target is 0 while the CPU count was never read.
	if s.req.Enabled() && s.last.logicalCPUs > 0 {
		snap.LogicalCPUs = s.last.logicalCPUs
		snap.TargetCPUs = targetCPUs(s.req, s.last.logicalCPUs)
	}
	snap.ActiveQuota, snap.EffectiveQuota = s.last.ins.Active, s.last.ins.Effective
	return snap
}

// state returns the State of the status. The first matching case decides.
func (s controllerStatus) state() State {
	switch {
	// No limit is requested and no quota needs to be set to unlimited.
	case !s.req.Enabled() && !s.quotaMayBeSet:
		return StateDisabled
	// A failure stays shown while a pass runs, also a pass for a new request.
	case s.last.failed():
		return StateDegraded
	// An unsupported host stays shown while a pass for a limit runs.
	case s.req.Enabled() && s.last.unsupported() != nil:
		return StateUnsupported
	// A pass for a new request has not recorded its result yet, or a pass changes the quota.
	case s.pending:
		return StatePending
	// The limit is off and the quota may still be set, so it is not unlimited yet.
	case !s.req.Enabled():
		return StatePending
	// The quota matches the limit.
	default:
		return StateApplied
	}
}
