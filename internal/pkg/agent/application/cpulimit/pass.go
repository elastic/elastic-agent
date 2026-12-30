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

// passStep names the step of a pass that failed.
type passStep string

const (
	stepCPUs    passStep = "cpus"
	stepInspect passStep = "inspect"
	stepApply   passStep = "apply"
	stepVerify  passStep = "verify"
	stepRemove  passStep = "remove"
)

// passResult is what one pass found for the limit requested when the pass started. A pass is one round of backend
// calls that checks and fixes the quota, or sets it to unlimited.
type passResult struct {
	// logicalCPUs is the last logical CPU count that was read, or 0 when none was read.
	logicalCPUs int
	// activeQuota and effectiveQuota are unknown when the pass did not read them.
	activeQuota    Quota
	effectiveQuota Quota
	// err is an unexpected failure, or an UnsupportedError.
	err error
	// step is the step that failed, or empty when err is nil.
	step passStep
	// fix is set when the check after Apply found a matching quota.
	fix *quotaFix
}

// quotaFix describes a check after an Apply attempt that found a matching quota.
type quotaFix struct {
	// applyErr is an Apply error after which the quota was right anyway.
	applyErr error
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
	return p.err == nil && p.activeQuota.mismatchErr(targetCPUs(req, p.logicalCPUs)) == nil
}

// logChange logs what the pass found for req, compared with prev, the result recorded before it. A repeated failure
// of the same step is a debug message. An unsupported host, a match and a recovery are logged only when they are new.
// A fix is logged only after an Apply error.
func (p passResult) logChange(log *logger.Logger, req limits.CPULimit, prev passResult) {
	unsupported := p.unsupported()
	// The host cannot enforce the CPU limit. It is logged unless the previous result has the same reason.
	if unsupported != nil {
		prevUnsupported := prev.unsupported()
		if prevUnsupported == nil || prevUnsupported.Reason != unsupported.Reason {
			log.Infow("CPU limit enforcement is not supported on this host",
				"reason", unsupported.Reason, "error.message", p.err.Error())
		}
		return
	}
	// The pass failed. The first failure of a step is a warning, a repeat is a debug message.
	if p.err != nil {
		action := "Failed to enforce the CPU limit"
		// With the limit off, the failed call sets the quota to unlimited.
		if !req.Enabled() {
			action = "Failed to set the CPU quota to unlimited"
		}
		if !prev.failed() || prev.step != p.step {
			log.Warnw(action+", will retry", "error.message", p.err.Error())
		} else {
			log.Debugw(action+" again, will retry", "error.message", p.err.Error())
		}
		return
	}
	// With the limit off, a pass without an error has nothing more to log.
	if !req.Enabled() {
		return
	}
	switch {
	case p.fix != nil:
		// Apply failed, but the quota is right.
		if p.fix.applyErr != nil {
			log.Warnw("The CPU quota is as expected although the change failed", "error.message", p.fix.applyErr.Error())
		}
	case !prev.failed() && !prev.matches(req):
		// The quota already matched, and the previous pass did not show it.
		fields := []any{
			"percent", req.Percent(), "logical_cpus", p.logicalCPUs, "target_cpus", targetCPUs(req, p.logicalCPUs),
		}
		log.Infow("The CPU quota matches the requested CPU limit", fields...)
	}
	// The previous pass failed and this one did not.
	if prev.failed() {
		log.Info("CPU limit enforcement recovered")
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
