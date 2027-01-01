// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
)

// Backend reads and sets the CPU quota of the collectors' group, the group that runs the collection components. The
// controller makes one call at a time.
// A backend that reuses a collectors' group, for example after a crash or a re-exec, clears its quota when it is
// created, because the controller makes no call until the first limit is requested. After that, only the controller
// sets the quota.
// A call returns promptly when its context is cancelled. A cancelled call returns an error, and must not leave the
// group in a state that the next call cannot read.
// An error has the same text for the same cause, because the controller compares error texts to decide whether the
// state changed.
//
// A backend returns one of two kinds of error. An UnsupportedError says that this host can never enforce a CPU
// limit, for example the kernel has no CPU quota support or the group cannot be created. The controller treats it as
// final and stops retrying until the request changes. Any other error is unexpected: the controller retries it with a
// growing delay. A permanent condition must not be returned as an unexpected error, because the controller would retry
// it forever and the state would stay degraded. A transient condition must not be returned as an UnsupportedError,
// because the controller would stop retrying. A backend should keep returning an UnsupportedError once it returned one;
// the controller trusts the quota it reads back.
type Backend interface {
	// LogicalCPUs returns the number of online logical CPUs. It is at least 1.
	LogicalCPUs(ctx context.Context) (int, error)
	// Inspect reads the active and the effective quota.
	Inspect(ctx context.Context) (Inspection, error)
	// Apply sets the quota of the collectors' group to cpus CPUs. It returns after the quota is in force, so the next
	// Inspect reads it, and the quota read back must be within the tolerance of cpus: half a percent. It is idempotent
	// and safe to cancel at any point; a cancelled Apply may or may not have changed the quota. The controller reads the
	// quota in the next check.
	Apply(ctx context.Context, cpus float64) error
	// SetUnlimited sets the quota of the collectors' group to unlimited. The group stays, because the components run in
	// it. It is idempotent and safe to cancel at any point; a cancelled SetUnlimited may or may not have changed the
	// quota. It may be called before any Apply, and succeeds without a change when no quota is set. It returns an
	// UnsupportedError only when no quota can exist; a failure to remove a quota is a plain error, so it is retried
	// and shown as degraded.
	SetUnlimited(ctx context.Context) error
	// Close releases what the backend created for the collectors' group, after the components that ran in it have
	// stopped: for example it removes the group, or sets its quota to unlimited when the group cannot be removed. The
	// owner of the controller calls it once, after Run returned, so the controller makes no call at the same time. It
	// is idempotent. A failure is reported to the caller and does not stop the Agent from stopping.
	Close(ctx context.Context) error
}

// Inspection describes the active and the effective quota.
type Inspection struct {
	// Active is the quota that the operating system enforces on the collectors' group, not a configured value. It is
	// none when no quota is set, or a set quota with a finite number of CPUs above 0. Any other value does not match
	// the target.
	Active Quota
	// Effective is the lowest quota on the collectors' group and the groups above it. It is unknown when it cannot be
	// worked out. It is only shown, as given.
	Effective Quota
}

// UnsupportedError reports that this host can never enforce a CPU limit. Every Backend method may return it.
type UnsupportedError struct {
	// Reason explains why, for example "the platform has no CPU quota support". It is a short fixed text with no host
	// details. It should not be empty. An empty Reason is shown as a default text.
	Reason string
}

// Error returns "CPU limit is not supported on this host: " followed by the reason.
func (e *UnsupportedError) Error() string {
	return "CPU limit is not supported on this host: " + e.Reason
}
