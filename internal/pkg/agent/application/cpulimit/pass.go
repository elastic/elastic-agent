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

// passResult is what one pass found for the limit requested when the pass started. A pass is one round of backend
// calls that reads the quota and sets it when it does not match the limit, or sets it to unlimited.
type passResult struct {
	// logicalCPUs is the last logical CPU count that was read, or 0 when none was read.
	logicalCPUs int
	// ins holds unknown quotas when the pass did not read them.
	ins Inspection
	// err is an unexpected failure, or an UnsupportedError.
	err error
}

// failed reports whether the pass ended with an unexpected failure.
func (p passResult) failed() bool {
	return p.err != nil && p.unsupported() == nil
}

// unsupported returns the UnsupportedError of the pass, or nil.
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

// readBackErr returns the error of a pass that called Apply and read the quota back. The quota read back decides: a
// matching quota is a success, also after an Apply error, and when it does not match, the Apply error tells why.
func readBackErr(applyErr, inspectErr, mismatchErr error) error {
	switch {
	case inspectErr != nil && applyErr != nil:
		return joinFailures(applyErr, inspectErr)
	case inspectErr != nil:
		return inspectErr
	case mismatchErr == nil:
		return nil
	case applyErr != nil:
		return fmt.Errorf("%w; %w", applyErr, mismatchErr)
	default:
		return mismatchErr
	}
}

// joinFailures joins the errors of Apply and of the read-back after it. An unexpected error wins over an
// UnsupportedError, so the result is unsupported only when both errors are.
func joinFailures(applyErr, inspectErr error) error {
	switch {
	case asUnsupported(applyErr) == nil && asUnsupported(inspectErr) != nil:
		return applyErr
	case asUnsupported(applyErr) != nil && asUnsupported(inspectErr) == nil:
		return inspectErr
	default:
		return fmt.Errorf("%w; %w", applyErr, inspectErr)
	}
}
