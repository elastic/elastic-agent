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

func TestUnsupportedErrorWithoutReason(t *testing.T) {
	require.Equal(t, "no reason given", asUnsupported(&UnsupportedError{}).Reason)
}
