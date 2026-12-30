// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"errors"

	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/limits"
)

// noReason is the Reason shown for an UnsupportedError with an empty Reason.
const noReason = "no reason given"

// passResult is what one pass found for the limit requested when the pass started. A pass is one round of backend
// calls that reads the quota and sets it when it does not match the limit, or sets it to unlimited.
type passResult struct {
	// limitOn is true when the pass ran for a limit.
	limitOn bool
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

// matches reports whether the pass ended with no error and with the quota that req asks for.
func (p passResult) matches(req limits.CPULimit) bool {
	return p.err == nil && p.ins.Active.mismatchErr(targetCPUs(req, p.logicalCPUs)) == nil
}

// logChange logs what the pass found for req. prev is the result recorded before it. A failure is a warning when its
// error text differs from the previous failure, and a debug message otherwise. A new match and a new unsupported reason
// are logged once at info. An unsupported host is not logged while the limit is off.
func (p passResult) logChange(log *logger.Logger, req limits.CPULimit, prev passResult) {
	// The host cannot enforce the CPU limit.
	if unsupported := p.unsupported(); unsupported != nil {
		prevUnsupported := prev.unsupported()
		if req.Enabled() && (prevUnsupported == nil || prevUnsupported.Reason != unsupported.Reason) {
			log.Infow("CPU limit enforcement is not supported on this host", "reason", unsupported.Reason)
		}
		return
	}
	// The pass failed.
	if p.err != nil {
		action := "Failed to enforce the CPU limit"
		if !req.Enabled() {
			action = "Failed to set the CPU quota of the collectors' group to unlimited"
		}
		fields := []any{
			"percent", req.Percent(), "target_cpus", targetCPUs(req, p.logicalCPUs), "error.message", p.err.Error(),
		}
		if prev.failed() && prev.err.Error() == p.err.Error() {
			log.Debugw(action+" again, will retry", fields...)
		} else {
			log.Warnw(action+", will retry", fields...)
		}
		return
	}
	// The quota matches, and the previous result did not show it.
	if req.Enabled() && !prev.matches(req) {
		log.Infow("The CPU quota of the collectors' group matches the CPU limit",
			"percent", req.Percent(), "logical_cpus", p.logicalCPUs, "target_cpus", targetCPUs(req, p.logicalCPUs))
	}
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
