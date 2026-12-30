// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"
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
