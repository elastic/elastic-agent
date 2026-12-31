// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"math"

	"github.com/elastic/elastic-agent/pkg/limits"
)

const (
	// cpuFloorPercent is the floor in percent of at most cpuFloorMaxCPUs logical CPUs.
	cpuFloorPercent = 5.0
	// cpuFloorMaxCPUs is the largest number of logical CPUs the floor counts.
	cpuFloorMaxCPUs = 32
)

// targetCPUs returns the number of CPUs the limit asks for, after the floor. The real limit can be lower, for example
// because of a lower quota on a group above the collectors' group.
// The floor keeps a low limit from leaving the collection components with too little CPU. It also applies on large
// hosts, by counting at most 32 CPUs.
// logicalCPUs is the number of online logical CPUs on the host and must be at least 1.
// The result can be below 1, for example 0.2. It is 0 when the limit is off.
func targetCPUs(limit limits.CPULimit, logicalCPUs int) float64 {
	if !limit.Enabled() {
		return 0
	}
	requested := float64(limit.Percent()) * float64(logicalCPUs) / 100
	floor := cpuFloorPercent * float64(min(logicalCPUs, cpuFloorMaxCPUs)) / 100
	return max(requested, floor)
}

// withinTolerance reports whether activeCPUs is the target: it differs from the target by less than half a percent of
// the target. NaN is never within the tolerance.
func withinTolerance(activeCPUs, target float64) bool {
	return math.Abs(activeCPUs-target) < target/200
}
