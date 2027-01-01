// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

// Package cpulimit keeps the CPU quota of the collectors' group matching the CPU limit and reports its state.
package cpulimit

import (
	"fmt"
	"math"

	"github.com/elastic/elastic-agent/pkg/limits"
)

// State is the state of the CPU limit.
type State string

const (
	// StateDisabled means no CPU limit is requested and the quota of the collectors' group does not need to be set to
	// unlimited. It is also the state before the first policy is read.
	StateDisabled State = "disabled"
	// StatePending means a new request is being applied or checked, a quota that differs from the target is being
	// corrected, or the quota is being set to unlimited, and there is no unresolved failure.
	StatePending State = "pending"
	// StateApplied means the target quota is set on the collectors' group and the operating system enforces it. It is
	// used only while a limit is requested. A lower quota on a group above the collectors' group can limit the
	// collection components more.
	StateApplied State = "applied"
	// StateUnsupported means a limit is requested but this host cannot enforce it by design.
	StateUnsupported State = "unsupported"
	// StateDegraded means an unexpected failure to set, read or check the quota, or to set it to unlimited, is not fixed
	// yet.
	StateDegraded State = "degraded"
)

// QuotaKind tells what is known about a quota.
type QuotaKind string

const (
	// QuotaUnknown means the quota is not known: it was not read, could not be read, or could not be worked out. It is
	// the zero value.
	QuotaUnknown QuotaKind = ""
	// QuotaNone means there is no quota: none is set on the collectors' group (active quota) or on any visible group
	// (effective quota).
	QuotaNone QuotaKind = "none"
	// QuotaSet means there is a quota. Quota.CPUs holds its value.
	QuotaSet QuotaKind = "set"
)

// Name returns the text used to show the kind to users or to send it to other systems. It is "unknown" for
// QuotaUnknown, and the kind value otherwise.
func (k QuotaKind) Name() string {
	if k == QuotaUnknown {
		return "unknown"
	}
	return string(k)
}

// Quota describes a CPU quota: unknown, none, or a number of CPUs. The zero value is unknown. It does not say if the
// value is wanted or found. The field that holds it says that.
type Quota struct {
	Kind QuotaKind
	// CPUs is the quota as a number of CPUs. It is used only when Kind is QuotaSet.
	CPUs float64
}

// CPUsOrZero returns CPUs when the quota is set, and 0 otherwise.
func (q Quota) CPUsOrZero() float64 {
	if q.Kind != QuotaSet {
		return 0
	}
	return q.CPUs
}

// mismatchErr returns nil when q is a quota of target CPUs, and an error that says what is wrong otherwise.
func (q Quota) mismatchErr(target float64) error {
	switch {
	case q.Kind == QuotaUnknown:
		return fmt.Errorf("the CPU quota is unknown, expected %.4g CPUs", target)
	case q.Kind != QuotaSet:
		return fmt.Errorf("no CPU quota is set, expected %.4g CPUs", target)
	case !withinTolerance(q.CPUs, target):
		return fmt.Errorf("the CPU quota is %.4g CPUs, expected %.4g CPUs", q.CPUs, target)
	default:
		return nil
	}
}

// Snapshot is one consistent view of the CPU limit.
type Snapshot struct {
	State State
	// Configured is the accepted CPU limit setting.
	Configured limits.CPULimit
	// LogicalCPUs is the number of online logical CPUs that the target is calculated from. It is 0 until it has been
	// read, and while the limit is off.
	LogicalCPUs int
	// TargetCPUs is the number of CPUs the limit asks for, after the floor. It is calculated from the logical CPU count
	// that was read last. It is 0 when the limit is off, and while the logical CPU count has not been read.
	TargetCPUs float64
	// ActiveQuota is the quota set on the collectors' group and enforced by the operating system, as the last finished
	// check read it.
	// It is unknown before the first check, after a failed read, after a failed read of the logical CPU count, after a
	// check that set the quota to unlimited or failed to, and when the State is StateDisabled.
	ActiveQuota Quota
	// EffectiveQuota is the lowest quota on the collectors' group and the groups above it, when it can be worked out.
	// It is for information only. It is unknown in the same cases as ActiveQuota, and also when it cannot be worked out.
	EffectiveQuota Quota
	// Err is the unexpected failure that is not fixed yet. It is set only when State is StateDegraded.
	Err error
	// Reason tells why this host cannot enforce the limit. It is set only when State is StateUnsupported.
	Reason string
}

// Equal reports whether s and o show the same state. Two errors are equal when their texts are equal. Two quotas of NaN
// CPUs are equal.
func (s Snapshot) Equal(o Snapshot) bool {
	if (s.Err == nil) != (o.Err == nil) || (s.Err != nil && s.Err.Error() != o.Err.Error()) {
		return false
	}
	if !s.ActiveQuota.equal(o.ActiveQuota) || !s.EffectiveQuota.equal(o.EffectiveQuota) {
		return false
	}
	// The fields compared above are cleared, because some error types cannot be compared and NaN is not equal to itself.
	s.Err, o.Err = nil, nil
	s.ActiveQuota, o.ActiveQuota = Quota{}, Quota{}
	s.EffectiveQuota, o.EffectiveQuota = Quota{}, Quota{}
	return s == o
}

// equal reports whether q and o are the same quota. Two NaN CPU values are equal.
func (q Quota) equal(o Quota) bool {
	return q.Kind == o.Kind && (q.CPUs == o.CPUs || math.IsNaN(q.CPUs) && math.IsNaN(o.CPUs))
}
