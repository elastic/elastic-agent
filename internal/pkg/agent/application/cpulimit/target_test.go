// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/limits"
)

func TestTargetCPUs(t *testing.T) {
	cases := []struct {
		name        string
		percent     int
		logicalCPUs int
		exp         float64
	}{
		{name: "the cap is off", percent: 0, logicalCPUs: 8, exp: 0},
		{name: "50% of 8 CPUs", percent: 50, logicalCPUs: 8, exp: 4},
		{name: "1% of 4 CPUs is raised to the floor", percent: 1, logicalCPUs: 4, exp: 0.2},
		{name: "1% of 200 CPUs is above the floor", percent: 1, logicalCPUs: 200, exp: 2},
		{name: "5% of 8 CPUs equals the floor", percent: 5, logicalCPUs: 8, exp: 0.4},
		{name: "1% of 32 CPUs is raised to the floor", percent: 1, logicalCPUs: 32, exp: 1.6},
		{name: "the floor does not grow above 32 CPUs", percent: 1, logicalCPUs: 33, exp: 1.6},
		{name: "4% of 40 CPUs equals the floor", percent: 4, logicalCPUs: 40, exp: 1.6},
		{name: "100% of 4096 CPUs", percent: 100, logicalCPUs: 4096, exp: 4096},
		{name: "30% of 5 CPUs is a fraction above the floor", percent: 30, logicalCPUs: 5, exp: 1.5},
		{name: "5% of 1 CPU equals the floor", percent: 5, logicalCPUs: 1, exp: 0.05},
		{name: "6% of 1 CPU is above the floor", percent: 6, logicalCPUs: 1, exp: 0.06},
		{name: "100% of 1 CPU", percent: 100, logicalCPUs: 1, exp: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var l limits.CPULimit
			if tc.percent > 0 {
				require.NoError(t, l.Unpack(float64(tc.percent)))
			}
			require.Equal(t, tc.exp, targetCPUs(l, tc.logicalCPUs))
		})
	}
}

func TestWithinTolerance(t *testing.T) {
	cases := []struct {
		name               string
		activeCPUs, target float64
		want               bool
	}{
		{name: "exact", activeCPUs: 4, target: 4, want: true},
		{name: "0.4% below", activeCPUs: 3.984, target: 4, want: true},
		{name: "0.4% above", activeCPUs: 4.016, target: 4, want: true},
		{name: "0.6% below", activeCPUs: 3.976, target: 4, want: false},
		{name: "0.6% above", activeCPUs: 4.024, target: 4, want: false},
		{name: "1 CPU, 5% and 6%", activeCPUs: 0.05, target: 0.06, want: false},
		{name: "1 CPU, 6% and 5%", activeCPUs: 0.06, target: 0.05, want: false},
		{name: "1 CPU, 7% and 6%", activeCPUs: 0.07, target: 0.06, want: false},
		{name: "1 CPU, 99% and 100%", activeCPUs: 0.99, target: 1, want: false},
		{name: "floor 1.6 and 1.92", activeCPUs: 1.92, target: 1.6, want: false},
		{name: "1.92 and floor 1.6", activeCPUs: 1.6, target: 1.92, want: false},
		{name: "floor 1.6 and 2", activeCPUs: 2, target: 1.6, want: false},
		{name: "large target, 0.4% above", activeCPUs: 2056, target: 2048, want: true},
		{name: "large target, 0.6% above", activeCPUs: 2060.5, target: 2048, want: false},
		// Both values are exact in float64, so the edge is exact.
		{name: "exactly half a percent above", activeCPUs: 100.5, target: 100, want: false},
		{name: "exactly half a percent below", activeCPUs: 99.5, target: 100, want: false},
		{name: "NaN", activeCPUs: math.NaN(), target: 4, want: false},
		{name: "target 0", activeCPUs: 0, target: 0, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, withinTolerance(tc.activeCPUs, tc.target))
		})
	}
}
