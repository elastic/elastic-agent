// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/limits"
)

// TestControllerStatusState checks which State wins when the inputs disagree.
func TestControllerStatusState(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no CPU quota support"}
	cases := []struct {
		name                   string
		enabled, quotaMayBeSet bool
		pending                bool
		err                    error
		want                   State
	}{
		{name: "limit off with no quota to set to unlimited hides an unsupported result", err: unsupported, want: StateDisabled},
		{name: "limit off with no quota to set to unlimited ignores pending", pending: true, want: StateDisabled},
		{name: "a failure to set the quota to unlimited", quotaMayBeSet: true, err: errBackend, want: StateDegraded},
		{name: "setting the quota to unlimited after an unsupported limit", quotaMayBeSet: true, pending: true, err: unsupported, want: StatePending},
		{name: "a failure stays shown while a check runs", enabled: true, quotaMayBeSet: true, pending: true, err: errBackend, want: StateDegraded},
		{name: "unsupported stays shown while a check runs", enabled: true, quotaMayBeSet: true, pending: true, err: unsupported, want: StateUnsupported},
		{name: "a check runs", enabled: true, quotaMayBeSet: true, pending: true, want: StatePending},
		{name: "limit off with a quota that may be set", quotaMayBeSet: true, want: StatePending},
		{name: "a confirmed limit", enabled: true, quotaMayBeSet: true, want: StateApplied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req limits.CPULimit
			if tc.enabled {
				req = cpuLimit(t, 50)
			}
			s := controllerStatus{req: req, quotaMayBeSet: tc.quotaMayBeSet, pending: tc.pending, last: passResult{err: tc.err}}
			require.Equal(t, tc.want, s.state())
		})
	}
}

func TestControllerStatusRecord(t *testing.T) {
	old := passResult{logicalCPUs: 8, ins: Inspection{Active: quotaSet(4), Effective: quotaSet(3)}, err: errBackend}

	t.Run("a check without a logical CPU count keeps the last count", func(t *testing.T) {
		s := controllerStatus{pending: true, last: old}
		s.record(passResult{})
		require.Equal(t, controllerStatus{last: passResult{logicalCPUs: 8}}, s)
	})
	t.Run("a check with a logical CPU count replaces it", func(t *testing.T) {
		s := controllerStatus{pending: true, last: old}
		cur := passResult{logicalCPUs: 16, ins: Inspection{Active: quotaSet(8), Effective: quotaSet(8)}}
		s.record(cur)
		require.Equal(t, controllerStatus{last: cur}, s)
	})
}

// TestControllerStatusSnapshotHidesOldValues checks that a snapshot with StateDisabled hides the stored values.
func TestControllerStatusSnapshotHidesOldValues(t *testing.T) {
	last := passResult{err: errBackend, ins: Inspection{Active: quotaSet(4), Effective: quotaSet(3)}, logicalCPUs: 8}
	s := controllerStatus{pending: true, last: last}
	require.Equal(t, Snapshot{State: StateDisabled}, s.snapshot())
	require.Equal(t, controllerStatus{pending: true, last: last}, s, "only the snapshot hides the values")
}

func TestControllerStatusSnapshot(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no CPU quota support"}
	quotas := Inspection{Active: quotaSet(4), Effective: quotaSet(3)}
	cases := []struct {
		name string
		s    controllerStatus
		want Snapshot
	}{
		{
			name: "degraded", s: controllerStatus{req: cpuLimit(t, 50), last: passResult{err: errBackend, ins: quotas, logicalCPUs: 8}},
			want: Snapshot{
				State: StateDegraded, Configured: cpuLimit(t, 50), LogicalCPUs: 8, TargetCPUs: 4, ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3), Err: errBackend,
			},
		},
		{
			name: "unsupported", s: controllerStatus{req: cpuLimit(t, 50), last: passResult{err: unsupported, ins: quotas, logicalCPUs: 8}},
			want: Snapshot{
				State: StateUnsupported, Configured: cpuLimit(t, 50), LogicalCPUs: 8, TargetCPUs: 4, ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3), Reason: "no CPU quota support",
			},
		},
		{
			name: "setting the quota to unlimited hides the logical CPU count and the target",
			s:    controllerStatus{quotaMayBeSet: true, pending: true, last: passResult{ins: quotas, logicalCPUs: 8}},
			want: Snapshot{State: StatePending, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(3)},
		},
		{
			name: "a limit has no target until the logical CPU count is read",
			s:    controllerStatus{req: cpuLimit(t, 50), pending: true},
			want: Snapshot{State: StatePending, Configured: cpuLimit(t, 50)},
		},
		{
			name: "a limit with a logical CPU count has its target",
			s:    controllerStatus{req: cpuLimit(t, 50), pending: true, last: passResult{logicalCPUs: 4}},
			want: Snapshot{State: StatePending, Configured: cpuLimit(t, 50), LogicalCPUs: 4, TargetCPUs: 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.s.snapshot())
		})
	}
}
