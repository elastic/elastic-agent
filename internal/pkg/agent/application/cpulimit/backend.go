// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
)

// Backend reads and changes the CPU quota of the Agent. Every method returns when its context is done. A change sent
// before the context ended must take effect, or be cancelled, before the next call starts.
type Backend interface {
	// LogicalCPUs returns the number of online logical CPUs. It is at least 1.
	LogicalCPUs(ctx context.Context) (int, error)
	// Inspect reads the active and the effective quota. Active is none when no quota is set.
	Inspect(ctx context.Context) (Inspection, error)
	// Apply sets the quota to cpus CPUs.
	Apply(ctx context.Context, cpus float64) error
	// Remove removes the quota.
	Remove(ctx context.Context) error
}

// Inspection describes the active and the effective quota.
type Inspection struct {
	// Active is the quota set on the Agent. It is never unknown.
	Active Quota
	// Effective is the quota that applies to the Agent after all limits that affect it. It is unknown when it cannot be
	// read.
	Effective Quota
}

// UnsupportedError reports that this host cannot enforce a CPU limit. Every Backend method may return it.
type UnsupportedError struct {
	// Reason explains why, for example "the platform has no CPU quota support". It is a short fixed text with no host
	// details. It must not be empty.
	Reason string
}

func (e *UnsupportedError) Error() string {
	return "CPU limit is not supported: " + e.Reason
}
