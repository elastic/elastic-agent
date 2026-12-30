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
	unsupported := &UnsupportedError{Reason: "no systemd"}
	cases := []struct {
		name                    string
		enabled, limitRequested bool
		pending                 bool
		err                     error
		want                    State
	}{
		{name: "limit off with nothing to undo hides an unsupported result", err: unsupported, want: StateDisabled},
		{name: "limit off while a new request is pending", pending: true, want: StateDisabled},
		{name: "a failed unlimited write", limitRequested: true, err: errBackend, want: StateDegraded},
		{name: "an unlimited write after an unsupported limit", limitRequested: true, pending: true, err: unsupported, want: StatePending},
		{name: "a failure stays while a pass runs", enabled: true, limitRequested: true, pending: true, err: errBackend, want: StateDegraded},
		{name: "unsupported stays while a pass runs", enabled: true, limitRequested: true, pending: true, err: unsupported, want: StateUnsupported},
		{name: "a pass runs", enabled: true, limitRequested: true, pending: true, want: StatePending},
		{name: "a confirmed limit", enabled: true, limitRequested: true, want: StateApplied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req limits.CPULimit
			if tc.enabled {
				req = cpuLimit(t, 50)
			}
			s := controllerStatus{pending: tc.pending, last: passResult{err: tc.err}}
			require.Equal(t, tc.want, s.state(req, tc.limitRequested))
		})
	}
}

func TestControllerStatusRecord(t *testing.T) {
	old := passResult{logicalCPUs: 8, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), err: errBackend}

	t.Run("a pass without a CPU count keeps the last count", func(t *testing.T) {
		s := controllerStatus{pending: true, last: old}
		s.record(passResult{})
		require.Equal(t, controllerStatus{last: passResult{logicalCPUs: 8}}, s)
	})
	t.Run("a pass with a CPU count replaces it", func(t *testing.T) {
		s := controllerStatus{pending: true, last: old}
		cur := passResult{logicalCPUs: 16, activeQuota: quotaSet(8), effectiveQuota: quotaSet(8)}
		s.record(cur)
		require.Equal(t, controllerStatus{last: cur}, s)
	})
}

// TestControllerStatusSnapshotHidesOldValues checks that a disabled snapshot hides the stored values.
func TestControllerStatusSnapshotHidesOldValues(t *testing.T) {
	s := controllerStatus{pending: true, last: passResult{
		err: errBackend, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8,
	}}
	require.Equal(t, Snapshot{State: StateDisabled}, s.snapshot(limitOff, false))
	require.Equal(t, controllerStatus{pending: true, last: passResult{
		err: errBackend, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8,
	}}, s, "only the snapshot hides the values")
}

func TestControllerStatusSnapshotErrOnlyWhenDegraded(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no systemd"}
	cases := []struct {
		name           string
		s              controllerStatus
		req            limits.CPULimit
		limitRequested bool
		want           Snapshot
	}{
		{
			name: "degraded", s: controllerStatus{last: passResult{err: errBackend, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8}},
			req: cpuLimit(t, 50),
			want: Snapshot{
				State: StateDegraded, Configured: cpuLimit(t, 50), LogicalCPUs: 8, TargetCPUs: 4, ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3), Err: errBackend,
			},
		},
		{
			name: "unsupported", s: controllerStatus{last: passResult{err: unsupported, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8}},
			req: cpuLimit(t, 50),
			want: Snapshot{
				State: StateUnsupported, Configured: cpuLimit(t, 50), LogicalCPUs: 8, TargetCPUs: 4, ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3), Reason: "no systemd",
			},
		},
		{
			name: "pending unlimited write", s: controllerStatus{pending: true, last: passResult{activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8}},
			req: limitOff, limitRequested: true,
			want: Snapshot{State: StatePending, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(3)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.s.snapshot(tc.req, tc.limitRequested))
		})
	}
}

func TestControllerStatusTarget(t *testing.T) {
	half := cpuLimit(t, 50)
	withCPUs := func(logicalCPUs int) controllerStatus {
		return controllerStatus{last: passResult{logicalCPUs: logicalCPUs}}
	}

	t.Run("no limit is 0, also before the CPU count is read", func(t *testing.T) {
		require.Zero(t, withCPUs(0).target(limitOff))
		require.Zero(t, withCPUs(4).target(limitOff))
	})
	t.Run("a limit is 0 until the CPU count is read", func(t *testing.T) {
		require.Zero(t, withCPUs(0).target(half))
	})
	t.Run("a limit with a CPU count is the target", func(t *testing.T) {
		require.Equal(t, 2.0, withCPUs(4).target(half))
	})
}
