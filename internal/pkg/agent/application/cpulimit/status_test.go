// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/limits"
)

func TestQuotaKindName(t *testing.T) {
	cases := map[QuotaKind]string{QuotaUnknown: "unknown", QuotaNone: "none", QuotaSet: "set"}
	for kind, want := range cases {
		require.Equal(t, want, kind.Name())
	}
}

func TestQuotaCPUsOrZero(t *testing.T) {
	require.Equal(t, 1.5, Quota{Kind: QuotaSet, CPUs: 1.5}.CPUsOrZero())
	require.Zero(t, Quota{Kind: QuotaNone, CPUs: 1.5}.CPUsOrZero())
	require.Zero(t, Quota{CPUs: 1.5}.CPUsOrZero())
}

func TestQuotaMismatchErr(t *testing.T) {
	cases := []struct {
		name    string
		quota   Quota
		target  float64
		wantErr string
	}{
		{name: "no quota", quota: Quota{Kind: QuotaNone}, target: 0.05, wantErr: "no CPU quota is set, expected 0.05 CPUs"},
		{name: "unknown quota", quota: Quota{}, target: 4, wantErr: "the CPU quota is unknown, expected 4 CPUs"},
		{name: "matching quota", quota: Quota{Kind: QuotaSet, CPUs: 4.016}, target: 4},
		{name: "quota outside the tolerance", quota: Quota{Kind: QuotaSet, CPUs: 2}, target: 1.6, wantErr: "the CPU quota is 2 CPUs, expected 1.6 CPUs"},
		{name: "difference at the third decimal", quota: Quota{Kind: QuotaSet, CPUs: 0.051}, target: 0.05, wantErr: "the CPU quota is 0.051 CPUs, expected 0.05 CPUs"},
		{name: "NaN quota", quota: Quota{Kind: QuotaSet, CPUs: math.NaN()}, target: 4, wantErr: "the CPU quota is NaN CPUs, expected 4 CPUs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.quota.mismatchErr(tc.target)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.wantErr)
		})
	}
}

// TestSnapshotEqual checks which snapshot differences make two snapshots unequal.
func TestSnapshotEqual(t *testing.T) {
	var half, other limits.CPULimit
	require.NoError(t, half.Unpack(int64(50)))
	require.NoError(t, other.Unpack(int64(60)))
	base := Snapshot{
		State:          StateDegraded,
		Configured:     half,
		LogicalCPUs:    4,
		TargetCPUs:     2,
		ActiveQuota:    Quota{Kind: QuotaSet, CPUs: 2},
		EffectiveQuota: Quota{Kind: QuotaSet, CPUs: 2},
		Err:            errors.New("quota mismatch"),
		Reason:         "reason",
	}
	// changed returns a copy of base with a new error of the same text and with f applied.
	changed := func(f func(s *Snapshot)) Snapshot {
		s := base
		s.Err = errors.New("quota mismatch")
		f(&s)
		return s
	}

	cases := []struct {
		name  string
		a, b  Snapshot
		equal bool
	}{
		{name: "same values and error text", a: base, b: changed(func(*Snapshot) {}), equal: true},
		{name: "no errors", a: changed(func(s *Snapshot) { s.Err = nil }), b: changed(func(s *Snapshot) { s.Err = nil }), equal: true},
		{name: "state", a: base, b: changed(func(s *Snapshot) { s.State = StateApplied })},
		{name: "configured", a: base, b: changed(func(s *Snapshot) { s.Configured = other })},
		{name: "logical CPUs", a: base, b: changed(func(s *Snapshot) { s.LogicalCPUs = 8 })},
		{name: "target CPUs", a: base, b: changed(func(s *Snapshot) { s.TargetCPUs = 3 })},
		{name: "active quota", a: base, b: changed(func(s *Snapshot) { s.ActiveQuota.CPUs = 3 })},
		{name: "effective quota", a: base, b: changed(func(s *Snapshot) { s.EffectiveQuota = Quota{} })},
		{name: "effective quota CPUs", a: base, b: changed(func(s *Snapshot) { s.EffectiveQuota.CPUs = 1 })},
		{name: "reason", a: base, b: changed(func(s *Snapshot) { s.Reason = "other reason" })},
		{name: "error set", a: changed(func(s *Snapshot) { s.Err = nil }), b: base},
		{name: "error cleared", a: base, b: changed(func(s *Snapshot) { s.Err = nil })},
		{name: "error text", a: base, b: changed(func(s *Snapshot) { s.Err = errors.New("inspect failed") })},
		{
			name:  "NaN quotas",
			a:     changed(func(s *Snapshot) { s.ActiveQuota.CPUs, s.EffectiveQuota.CPUs = math.NaN(), math.NaN() }),
			b:     changed(func(s *Snapshot) { s.ActiveQuota.CPUs, s.EffectiveQuota.CPUs = math.NaN(), math.NaN() }),
			equal: true,
		},
		{name: "NaN and a number", a: base, b: changed(func(s *Snapshot) { s.ActiveQuota.CPUs = math.NaN() })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.equal, tc.a.Equal(tc.b))
			require.Equal(t, tc.equal, tc.b.Equal(tc.a))
		})
	}
}
