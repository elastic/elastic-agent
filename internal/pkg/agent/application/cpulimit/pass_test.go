// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/limits"
)

func TestPassResultFailedAndUnsupported(t *testing.T) {
	unsupported := &UnsupportedError{Reason: "no CPU quota support"}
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

func TestPassResultMatches(t *testing.T) {
	half := cpuLimit(t, 50)
	cases := []struct {
		name string
		req  limits.CPULimit
		pass passResult
		want bool
	}{
		{name: "error", req: half, pass: passResult{logicalCPUs: 8, ins: Inspection{Active: quotaSet(4)}, err: errBackend}},
		{name: "unknown quota", req: half, pass: passResult{logicalCPUs: 8, ins: Inspection{Active: Quota{}}}},
		{name: "matching quota", req: half, pass: passResult{logicalCPUs: 8, ins: Inspection{Active: quotaSet(4)}}, want: true},
		{name: "quota for another target", req: half, pass: passResult{logicalCPUs: 8, ins: Inspection{Active: quotaSet(2)}}},
		{name: "floor, 3% of 4 CPUs", req: cpuLimit(t, 3), pass: passResult{logicalCPUs: 4, ins: Inspection{Active: quotaSet(0.2)}},
			want: true},
		{name: "floor, 4% of 4 CPUs", req: cpuLimit(t, 4), pass: passResult{logicalCPUs: 4, ins: Inspection{Active: quotaSet(0.2)}},
			want: true},
		// The target of the limit off is 0 CPUs, which no quota matches.
		{name: "limit off, no quota", req: limitOff, pass: passResult{ins: Inspection{Active: quotaNone}}},
		{name: "limit off, a quota", req: limitOff, pass: passResult{logicalCPUs: 8, ins: Inspection{Active: quotaSet(4)}}},
		{name: "limit on, no CPU count", req: half, pass: passResult{ins: Inspection{Active: quotaSet(4)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.pass.matches(tc.req))
		})
	}
}
