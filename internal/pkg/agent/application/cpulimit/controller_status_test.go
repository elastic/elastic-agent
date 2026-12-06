// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/limits"
)

// TestControllerStatusState checks the State for every combination of the inputs.
func TestControllerStatusState(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no systemd"}
	cases := []struct {
		enabled, mayRemove, pending bool
		err                         error
		want                        State
	}{
		{false, false, false, nil, StateDisabled},
		{false, false, false, errBackend, StateDisabled},
		{false, false, false, unsupported, StateDisabled},
		{false, false, true, nil, StateDisabled},
		{false, false, true, errBackend, StateDisabled},
		{false, false, true, unsupported, StateDisabled},
		{false, true, false, nil, StateDisabled},
		{false, true, false, errBackend, StateDegraded},
		{false, true, false, unsupported, StateDisabled},
		{false, true, true, nil, StatePending},
		{false, true, true, errBackend, StateDegraded},
		{false, true, true, unsupported, StatePending},
		{true, false, false, nil, StateApplied},
		{true, false, false, errBackend, StateDegraded},
		{true, false, false, unsupported, StateUnsupported},
		{true, false, true, nil, StatePending},
		{true, false, true, errBackend, StateDegraded},
		{true, false, true, unsupported, StateUnsupported},
		{true, true, false, nil, StateApplied},
		{true, true, false, errBackend, StateDegraded},
		{true, true, false, unsupported, StateUnsupported},
		{true, true, true, nil, StatePending},
		{true, true, true, errBackend, StateDegraded},
		{true, true, true, unsupported, StateUnsupported},
	}
	for _, tc := range cases {
		name := fmt.Sprintf("enabled=%t mayRemove=%t pending=%t err=%v", tc.enabled, tc.mayRemove, tc.pending, tc.err)
		t.Run(name, func(t *testing.T) {
			var req limits.CPULimit
			if tc.enabled {
				req = cpuLimit(t, 50)
			}
			s := controllerStatus{pending: tc.pending, last: passResult{err: tc.err}}
			require.Equal(t, tc.want, s.state(req, tc.mayRemove))
		})
	}
}

func TestControllerStatusStartRequest(t *testing.T) {
	s := controllerStatus{last: passResult{
		err: errBackend, step: stepApply, fix: &quotaFix{}, activeQuota: quotaSet(4),
		effectiveQuota: quotaSet(3), logicalCPUs: 8,
	}}
	s.startRequest()
	require.Equal(t, controllerStatus{pending: true, last: passResult{
		activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8,
	}}, s, "only pending and the error change")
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
	require.Equal(t, Snapshot{State: StateDisabled, TargetQuota: quotaNone}, s.snapshot(capOff, false))
	require.Equal(t, controllerStatus{pending: true, last: passResult{
		err: errBackend, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8,
	}}, s, "only the snapshot hides the values")
}

func TestControllerStatusSnapshotErrOnlyWhenDegraded(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no systemd"}
	cases := []struct {
		name      string
		s         controllerStatus
		req       limits.CPULimit
		mayRemove bool
		want      Snapshot
	}{
		{
			name: "degraded", s: controllerStatus{last: passResult{err: errBackend, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8}},
			req: cpuLimit(t, 50),
			want: Snapshot{
				State: StateDegraded, Configured: cpuLimit(t, 50), TargetQuota: quotaSet(4), ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3), Err: errBackend,
			},
		},
		{
			name: "unsupported", s: controllerStatus{last: passResult{err: unsupported, activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8}},
			req: cpuLimit(t, 50),
			want: Snapshot{
				State: StateUnsupported, Configured: cpuLimit(t, 50), TargetQuota: quotaSet(4), ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3), Reason: "no systemd",
			},
		},
		{
			name: "pending removal", s: controllerStatus{pending: true, last: passResult{activeQuota: quotaSet(4), effectiveQuota: quotaSet(3), logicalCPUs: 8}},
			req: capOff, mayRemove: true,
			want: Snapshot{State: StatePending, TargetQuota: quotaNone, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(3)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.s.snapshot(tc.req, tc.mayRemove))
		})
	}
}

func TestTargetQuota(t *testing.T) {
	half := cpuLimit(t, 50)
	withCPUs := func(logicalCPUs int) controllerStatus {
		return controllerStatus{last: passResult{logicalCPUs: logicalCPUs}}
	}

	t.Run("no cap is none, also before the CPU count is read", func(t *testing.T) {
		require.Equal(t, quotaNone, withCPUs(0).targetQuota(capOff))
		require.Equal(t, quotaNone, withCPUs(4).targetQuota(capOff))
	})
	t.Run("a cap is unknown until the CPU count is read", func(t *testing.T) {
		require.Equal(t, Quota{}, withCPUs(0).targetQuota(half))
	})
	t.Run("a cap with a CPU count is the target", func(t *testing.T) {
		require.Equal(t, quotaSet(2), withCPUs(4).targetQuota(half))
	})
}
