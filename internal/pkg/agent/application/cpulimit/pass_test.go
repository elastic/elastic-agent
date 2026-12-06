// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/limits"
)

func TestPassResultFailedAndUnsupported(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no systemd"}
	cases := []struct {
		name            string
		err             error
		wantFailed      bool
		wantUnsupported *UnsupportedError
	}{
		{name: "nil", err: nil},
		{name: "plain error", err: errBackend, wantFailed: true},
		{name: "unsupported", err: unsupported, wantUnsupported: unsupported},
		{name: "wrapped", err: fmt.Errorf("probe: %w", unsupported), wantUnsupported: unsupported},
		{name: "joined with a failure", err: fmt.Errorf("%w; %w", errBackend, unsupported), wantUnsupported: unsupported},
		{name: "errors.Join with a failure", err: errors.Join(errBackend, unsupported), wantUnsupported: unsupported},
		{name: "typed nil", err: (*UnsupportedError)(nil), wantFailed: true},
		{name: "wrapped typed nil", err: fmt.Errorf("probe: %w", (*UnsupportedError)(nil)), wantFailed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := passResult{err: tc.err}
			require.Equal(t, tc.wantFailed, p.failed())
			require.Same(t, tc.wantUnsupported, p.unsupported())
			require.Same(t, tc.wantUnsupported, asUnsupported(tc.err))
		})
	}
}

func TestUnsupportedErrorWithoutReason(t *testing.T) {
	require.Equal(t, "no reason given", asUnsupported(&UnsupportedError{}).Reason)
}

func TestLogChange(t *testing.T) {
	type entry struct {
		level  zapcore.Level
		msg    string
		fields map[string]any
	}
	half := cpuLimit(t, 50)
	target := map[string]any{"percent": int64(50), "logical_cpus": int64(8), "target_cpus": 4.0}
	errField := map[string]any{"error.message": "backend failure"}
	unsupportedA := &UnsupportedError{Reason: "no systemd"}
	unsupportedB := &UnsupportedError{Reason: "no cgroup"}
	unsupportedFieldsA := map[string]any{"reason": "no systemd", "error.message": "CPU limit is not supported: no systemd"}
	unsupportedFieldsB := map[string]any{"reason": "no cgroup", "error.message": "CPU limit is not supported: no cgroup"}

	applied := passResult{logicalCPUs: 8, activeQuota: quotaSet(4), effectiveQuota: quotaSet(4)}
	fixedPass := applied
	fixedPass.fix = &quotaFix{}
	fixedApplyErr := applied
	fixedApplyErr.fix = &quotaFix{applyErr: errBackend}
	failed := passResult{logicalCPUs: 8, err: errBackend, step: stepApply}
	failedVerify := passResult{logicalCPUs: 8, err: errBackend, step: stepVerify}
	failedRemoval := passResult{err: errBackend, step: stepRemove}
	// cleared is a failed pass whose error a changed request forgot.
	cleared := passResult{logicalCPUs: 8}
	unsupportedApply := passResult{err: unsupportedA, step: stepApply}
	// otherTarget is a pass that found the quota of 25% and no error.
	otherTarget := passResult{logicalCPUs: 8, activeQuota: quotaSet(2), effectiveQuota: quotaSet(2)}

	cases := []struct {
		name      string
		req       limits.CPULimit
		prev, cur passResult
		want      []entry
	}{
		{name: "first failure warns", req: half, prev: applied, cur: failed, want: []entry{
			{zapcore.WarnLevel, "Failed to enforce the CPU limit, will retry", errField},
		}},
		{name: "repeated failure is debug", req: half, prev: failed, cur: failed, want: []entry{
			{zapcore.DebugLevel, "Failed to enforce the CPU limit again, will retry", errField},
		}},
		{name: "failure of another step warns again", req: half, prev: failed, cur: failedVerify, want: []entry{
			{zapcore.WarnLevel, "Failed to enforce the CPU limit, will retry", errField},
		}},
		{name: "first failed removal warns", req: capOff, prev: applied, cur: failedRemoval, want: []entry{
			{zapcore.WarnLevel, "Failed to remove the CPU quota, will retry", errField},
		}},
		{name: "changed request warns again", req: half, prev: cleared, cur: failed, want: []entry{
			{zapcore.WarnLevel, "Failed to enforce the CPU limit, will retry", errField},
		}},
		{name: "failure after unsupported warns", req: half, prev: unsupportedApply, cur: failed, want: []entry{
			{zapcore.WarnLevel, "Failed to enforce the CPU limit, will retry", errField},
		}},
		{name: "unsupported after failure logs unsupported", req: half, prev: failed, cur: passResult{err: unsupportedA},
			want: []entry{
				{zapcore.InfoLevel, "CPU limit enforcement is not supported on this host", unsupportedFieldsA},
			}},
		{name: "success after failure recovers", req: half, prev: failed, cur: applied, want: []entry{
			{zapcore.InfoLevel, "CPU limit enforcement recovered", map[string]any{}},
		}},
		{name: "success after success logs nothing", req: half, prev: applied, cur: applied},
		{name: "first unsupported logs", req: half, prev: applied, cur: passResult{err: unsupportedA}, want: []entry{
			{zapcore.InfoLevel, "CPU limit enforcement is not supported on this host", unsupportedFieldsA},
		}},
		{name: "same unsupported reason logs nothing", req: half, prev: passResult{err: unsupportedA},
			cur: passResult{err: unsupportedA}},
		{name: "new unsupported reason logs", req: half, prev: passResult{err: unsupportedA},
			cur: passResult{err: unsupportedB}, want: []entry{
				{zapcore.InfoLevel, "CPU limit enforcement is not supported on this host", unsupportedFieldsB},
			}},
		{name: "fixed without an Apply error logs nothing", req: half, prev: applied, cur: fixedPass},
		{name: "fixed with an Apply error warns every time", req: half, prev: fixedApplyErr, cur: fixedApplyErr, want: []entry{
			{zapcore.WarnLevel, "The CPU quota is as expected although the change failed", errField},
		}},
		{name: "removal after a failed removal logs nothing", req: capOff, prev: failedRemoval, cur: passResult{}},
		{name: "first confirmed match logs", req: half, cur: applied, want: []entry{
			{zapcore.InfoLevel, "The CPU quota matches the requested CPU limit", target},
		}},
		{name: "match after unsupported logs", req: half, prev: passResult{err: unsupportedA}, cur: applied, want: []entry{
			{zapcore.InfoLevel, "The CPU quota matches the requested CPU limit", target},
		}},
		{name: "match after a changed target logs", req: half, prev: otherTarget, cur: applied, want: []entry{
			{zapcore.InfoLevel, "The CPU quota matches the requested CPU limit", target},
		}},
		{name: "match after fixed logs nothing", req: half, prev: fixedPass, cur: applied},
		{name: "pass with the cap off logs nothing", req: capOff, prev: applied, cur: passResult{}},
		{name: "repeated failed removal is debug", req: capOff, prev: failedRemoval, cur: failedRemoval, want: []entry{
			{zapcore.DebugLevel, "Failed to remove the CPU quota again, will retry", errField},
		}},
		{name: "fixed after failure recovers", req: half, prev: failed, cur: fixedPass, want: []entry{
			{zapcore.InfoLevel, "CPU limit enforcement recovered", map[string]any{}},
		}},
		{name: "fixed with an Apply error after failure logs the fix and recovers", req: half, prev: failed, cur: fixedApplyErr,
			want: []entry{
				{zapcore.WarnLevel, "The CPU quota is as expected although the change failed", errField},
				{zapcore.InfoLevel, "CPU limit enforcement recovered", map[string]any{}},
			}},
		// 3% and 4% of 4 CPUs both give the floor of 0.2 CPUs, so the quota of prev already matches the new request.
		{name: "match of a changed request with the same target logs nothing", req: cpuLimit(t, 4),
			prev: passResult{logicalCPUs: 4, activeQuota: quotaSet(0.2)},
			cur:  passResult{logicalCPUs: 4, activeQuota: quotaSet(0.2), effectiveQuota: quotaSet(0.2)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log, logs := loggertest.New(t.Name())
			tc.cur.logChange(log, tc.req, tc.prev)
			var got []entry
			for _, e := range logs.All() {
				got = append(got, entry{e.Level, e.Message, e.ContextMap()})
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestPassResultMatches(t *testing.T) {
	half := cpuLimit(t, 50)
	cases := []struct {
		name string
		req  limits.CPULimit
		pass passResult
		want bool
	}{
		{name: "error", req: half, pass: passResult{logicalCPUs: 8, activeQuota: quotaSet(4), err: errBackend}},
		{name: "unknown quota", req: half, pass: passResult{logicalCPUs: 8, activeQuota: Quota{}}},
		{name: "matching quota", req: half, pass: passResult{logicalCPUs: 8, activeQuota: quotaSet(4)}, want: true},
		{name: "quota for another target", req: half, pass: passResult{logicalCPUs: 8, activeQuota: quotaSet(2)}},
		{name: "floor, 3% of 4 CPUs", req: cpuLimit(t, 3), pass: passResult{logicalCPUs: 4, activeQuota: quotaSet(0.2)},
			want: true},
		{name: "floor, 4% of 4 CPUs", req: cpuLimit(t, 4), pass: passResult{logicalCPUs: 4, activeQuota: quotaSet(0.2)},
			want: true},
		// The target of the cap off is 0 CPUs, which no quota matches.
		{name: "cap off, no quota", req: capOff, pass: passResult{activeQuota: quotaNone}},
		{name: "cap off, a quota", req: capOff, pass: passResult{logicalCPUs: 8, activeQuota: quotaSet(4)}},
		{name: "cap on, no CPU count", req: half, pass: passResult{activeQuota: quotaSet(4)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.pass.matches(tc.req))
		})
	}
}
