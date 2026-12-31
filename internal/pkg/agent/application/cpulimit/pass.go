// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"
	"fmt"
)

// noReason is the Reason shown for an UnsupportedError with an empty Reason.
const noReason = "no reason given"

// passResult is what one check found for the limit requested when the check started. The code calls a check a pass.
type passResult struct {
	// logicalCPUs is the last logical CPU count that was read, or 0 when none was read.
	logicalCPUs int
	// ins holds unknown quotas when the check did not read them.
	ins Inspection
	// err is an unexpected failure, or an UnsupportedError.
	err error
}

// failed reports whether the check ended with an unexpected failure.
func (p passResult) failed() bool {
	return p.err != nil && p.unsupported() == nil
}

// unsupported returns the UnsupportedError of the check, or nil.
func (p passResult) unsupported() *UnsupportedError {
	return asUnsupported(p.err)
}

// asUnsupported returns the UnsupportedError in err, or nil. A nil *UnsupportedError is a failure, not an unsupported
// host. An empty Reason becomes noReason.
func asUnsupported(err error) *UnsupportedError {
	var unsupported *UnsupportedError
	if !errors.As(err, &unsupported) || unsupported == nil {
		return nil
	}
	if unsupported.Reason == "" {
		return &UnsupportedError{Reason: noReason}
	}
	return unsupported
}

// readBackErr returns the error of a check that called Apply and read the quota back. The quota read back decides: a
// matching quota is a success, also after an Apply error, and when it does not match, the Apply error tells why.
func readBackErr(applyErr, inspectErr, mismatchErr error) error {
	switch {
	// Both calls failed.
	case inspectErr != nil && applyErr != nil:
		return joinFailures(applyErr, inspectErr)
	// Only the read-back failed.
	case inspectErr != nil:
		return inspectErr
	// The quota matches.
	case mismatchErr == nil:
		return nil
	// Apply failed and the quota does not match.
	case applyErr != nil:
		return fmt.Errorf("%w; %w", applyErr, mismatchErr)
	// The quota does not match.
	default:
		return mismatchErr
	}
}

// joinFailures joins the errors of Apply and of the read-back after it. An unexpected error wins over an
// UnsupportedError, so the result is unsupported only when both errors are.
func joinFailures(applyErr, inspectErr error) error {
	switch {
	// Only the read-back is unsupported, so the Apply error wins.
	case asUnsupported(applyErr) == nil && asUnsupported(inspectErr) != nil:
		return applyErr
	// Only Apply is unsupported, so the read-back error wins.
	case asUnsupported(applyErr) != nil && asUnsupported(inspectErr) == nil:
		return inspectErr
	// Both errors are unexpected, or both are unsupported.
	default:
		return fmt.Errorf("%w; %w", applyErr, inspectErr)
	}
}
