// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

// Package cpulimit enforces one CPU cap for the Agent and its components. It also reports the cap state.
package cpulimit

import (
	"fmt"
	"math"

	"github.com/elastic/elastic-agent/pkg/limits"
)

// State is the state of the CPU cap.
type State string

const (
	// StateDisabled means no cap is requested and no quota removal is needed: no pass for a cap has seen or written a
	// quota in this process, or a removal has succeeded.
	StateDisabled State = "disabled"
	// StatePending means one of these is waiting or in progress: a first check, a change of the quota, or the first
	// try to remove the quota after the cap is turned off. A failed removal shows StateDegraded while it is retried.
	StatePending State = "pending"
	// StateApplied means the requested cap is set and confirmed. It is used only while a cap is requested. A lower
	// quota from outside the Agent may still limit the Agent more.
	StateApplied State = "applied"
	// StateUnsupported means a cap is requested but this host cannot enforce it by design.
	StateUnsupported State = "unsupported"
	// StateDegraded means an unexpected failure is not fixed yet. This includes a failed removal of the quota after the
	// cap is turned off, even when the removal reports an unsupported host.
	StateDegraded State = "degraded"
)

// QuotaKind tells what is known about a quota.
type QuotaKind string

const (
	// QuotaUnknown means the quota is not known: it was not read, was not read yet, could not be read, or could not be
	// worked out. It is the zero value.
	QuotaUnknown QuotaKind = ""
	// QuotaNone means there is no quota: a check found that none is set, or no cap is requested.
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
	case q.Kind != QuotaSet:
		return fmt.Errorf("no CPU quota is set, expected %.4g CPUs", target)
	case !withinTolerance(q.CPUs, target):
		return fmt.Errorf("the CPU quota is %.4g CPUs, expected %.4g CPUs", q.CPUs, target)
	default:
		return nil
	}
}

// validCPUs reports whether CPUs is valid. A set quota needs a finite number above 0.
func (q Quota) validCPUs() bool {
	return q.Kind != QuotaSet || (q.CPUs > 0 && !math.IsInf(q.CPUs, 1))
}

// Snapshot is one consistent view of the CPU cap.
type Snapshot struct {
	State State
	// Configured is the accepted CPU setting.
	Configured limits.CPULimit
	// TargetQuota is the quota the cap asks for, after the floor. It uses the CPU count that the last recorded pass
	// read. It is none when no cap is requested. It is unknown when the CPU count was never read, because then it
	// cannot be computed. The active quota can differ from the target by less than half a percent.
	TargetQuota Quota
	// ActiveQuota is the quota set on the Agent, as the last recorded pass read it. It is unknown before the
	// first check, after a pass that did not read it (a failed check or a removal), and when the State is
	// StateDisabled.
	ActiveQuota Quota
	// EffectiveQuota is the CPU quota that applies to the Agent after the limits above it, when it can be worked out.
	// It is for information only. It is unknown in the same cases as ActiveQuota, and also when it cannot be worked out.
	EffectiveQuota Quota
	// Err is the unexpected failure that is not fixed yet. It is set only when State is StateDegraded.
	Err error
	// Reason tells why this host cannot enforce the cap. It is set only when State is StateUnsupported.
	Reason string
}

// Equal reports whether s and o show the same state. Two errors are equal when their texts are equal.
func (s Snapshot) Equal(o Snapshot) bool {
	if (s.Err == nil) != (o.Err == nil) || (s.Err != nil && s.Err.Error() != o.Err.Error()) {
		return false
	}
	// Err is cleared first, because some error types cannot be compared.
	s.Err, o.Err = nil, nil
	return s == o
}
