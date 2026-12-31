// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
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

func TestUnsupportedErrorWithoutReasonGetsDefaultReason(t *testing.T) {
	require.Equal(t, "no reason given", asUnsupported(&UnsupportedError{}).Reason)
}

func TestReadBackErr(t *testing.T) {
	errApply := errors.New("apply failure")
	errMismatch := errors.New("quota mismatch")
	cases := []struct {
		name                              string
		applyErr, inspectErr, mismatchErr error
		wantFailed                        bool
		wantUnsupported                   bool
		// wantErrIs are the errors that the result wraps.
		wantErrIs []error
	}{
		{name: "the quota matches"},
		{name: "the quota matches after an Apply error", applyErr: errApply},
		{name: "the quota does not match", mismatchErr: errMismatch, wantFailed: true, wantErrIs: []error{errMismatch}},
		{
			name: "the quota does not match after an Apply error", applyErr: errApply, mismatchErr: errMismatch, wantFailed: true,
			wantErrIs: []error{errApply, errMismatch},
		},
		{
			name: "the quota does not match after an unsupported Apply", applyErr: errNoQuotaSupport, mismatchErr: errMismatch,
			wantUnsupported: true,
		},
		{name: "the read-back fails", inspectErr: errBackend, mismatchErr: errMismatch, wantFailed: true, wantErrIs: []error{errBackend}},
		{
			name: "Apply and the read-back fail", applyErr: errApply, inspectErr: errBackend, mismatchErr: errMismatch, wantFailed: true,
			wantErrIs: []error{errApply, errBackend},
		},
		{
			name: "Apply and the read-back unsupported", applyErr: errNoQuotaSupport, inspectErr: errNoQuotaSupport, mismatchErr: errMismatch,
			wantUnsupported: true,
		},
		{
			name: "Apply fails and the read-back unsupported", applyErr: errApply, inspectErr: errNoQuotaSupport, mismatchErr: errMismatch,
			wantFailed: true, wantErrIs: []error{errApply},
		},
		{
			name: "Apply unsupported and the read-back fails", applyErr: errNoQuotaSupport, inspectErr: errBackend, mismatchErr: errMismatch,
			wantFailed: true, wantErrIs: []error{errBackend},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := passResult{err: readBackErr(tc.applyErr, tc.inspectErr, tc.mismatchErr)}
			require.Equal(t, tc.wantFailed, p.failed())
			require.Equal(t, tc.wantUnsupported, p.unsupported() != nil)
			for _, err := range tc.wantErrIs {
				require.ErrorIs(t, p.err, err)
			}
		})
	}
}
