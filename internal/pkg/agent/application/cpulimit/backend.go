// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
)

// Backend reads and changes the CPU quota of the collectors' group, the group that runs the collection components. The
// controller is the only writer of the collectors' group quota, and it makes one call at a time.
// Every method must stop promptly when its context is cancelled, and release any lock it holds when it returns. A
// cancelled call returns an error, and must not leave the group in a state that the next call cannot read.
// An error must have the same text for the same cause, because the controller compares error texts to decide how to
// log a failure.
// A backend that reuses a collectors' group, for example after a crash or a re-exec, must start with no quota on it,
// because the controller makes no call when no limit is requested.
type Backend interface {
	// LogicalCPUs returns the number of online logical CPUs. It is at least 1.
	LogicalCPUs(ctx context.Context) (int, error)
	// Inspect reads the active and the effective quota.
	Inspect(ctx context.Context) (Inspection, error)
	// Apply sets the quota of the collectors' group to cpus CPUs. It is idempotent and safe to cancel between OS
	// steps. A cancelled Apply may or may not have changed the quota; the controller reads the quota in the next pass.
	Apply(ctx context.Context, cpus float64) error
	// SetUnlimited sets the quota of the collectors' group to unlimited. The group stays, because the components run in
	// it.
	SetUnlimited(ctx context.Context) error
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

// UnsupportedError reports that this host cannot enforce a CPU limit. Every Backend method may return it.
type UnsupportedError struct {
	// Reason explains why, for example "the platform has no CPU quota support". It is a short fixed text with no host
	// details. It should not be empty. An empty Reason is shown as a default text.
	Reason string
}

// Error returns the error text with the reason.
func (e *UnsupportedError) Error() string {
	return "CPU limit is not supported: " + e.Reason
}
