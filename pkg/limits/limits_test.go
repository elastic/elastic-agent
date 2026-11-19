// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package limits

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/internal/pkg/config"
)

func TestApply(t *testing.T) {
	t.Cleanup(runtime.SetDefaultGOMAXPROCS)

	runtime.SetDefaultGOMAXPROCS() // reset before the tests in case changed elsewhere
	defaultGOMAXPROCS := runtime.GOMAXPROCS(0)

	cases := []struct {
		name                string
		c                   *config.Config
		expGoMaxProcsStored int
		expGoMaxProcsReal   int
	}{
		{
			name:                "does not set GOMAXPROCS if there is no section",
			c:                   config.MustNewConfigFrom(``),
			expGoMaxProcsStored: 0,
			expGoMaxProcsReal:   defaultGOMAXPROCS,
		},
		{
			name:                "does not set GOMAXPROCS if there is no limits",
			c:                   config.MustNewConfigFrom(`agent.limits:`),
			expGoMaxProcsStored: 0,
			expGoMaxProcsReal:   defaultGOMAXPROCS,
		},
		{
			name:                "sets GOMAXPROCS if set in the config",
			c:                   config.MustNewConfigFrom(`agent.limits.go_max_procs: 99`),
			expGoMaxProcsStored: 99,
			expGoMaxProcsReal:   99,
		},
		{
			name:                "resets GOMAXPROCS if there is no value",
			c:                   config.MustNewConfigFrom(``),
			expGoMaxProcsStored: 0,
			expGoMaxProcsReal:   defaultGOMAXPROCS,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			err := Apply(tc.c)
			require.NoError(t, err)
			require.Equal(t, tc.expGoMaxProcsStored, GoMaxProcs(), "stored value should be valid")
			require.Equal(t, tc.expGoMaxProcsReal, runtime.GOMAXPROCS(0), "actual runtime value should be valid")
		})
	}
}

func TestAddLimitsOnChangeCallback(t *testing.T) {
	id := "test-id"
	called := false

	t.Run("triggers added callback on setting a new value", func(t *testing.T) {
		called = false
		AddLimitsOnChangeCallback(func(new, old LimitsConfig) {
			require.Equal(t, 0, old.GoMaxProcs)
			require.Equal(t, 99, new.GoMaxProcs)
			called = true
		}, id)
		err := Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 99`))
		require.NoError(t, err)
		require.True(t, called, "callback must be called")
	})

	t.Run("triggers added callback on resetting the value", func(t *testing.T) {
		called = false
		AddLimitsOnChangeCallback(func(new, old LimitsConfig) {
			require.Equal(t, 99, old.GoMaxProcs)
			require.Equal(t, 0, new.GoMaxProcs)
			called = true
		}, id)
		err := Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 0`))
		require.NoError(t, err)
		require.True(t, called, "callback must be called")
	})

	t.Run("does not trigger removed callback", func(t *testing.T) {
		called = false
		RemoveLimitsOnChangeCallback(id)
		err := Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 99`))
		require.NoError(t, err)
		require.False(t, called, "callback must not be called")
	})
}

func TestResetRestoresTheRuntimeDefault(t *testing.T) {
	t.Cleanup(runtime.SetDefaultGOMAXPROCS)

	original := setRuntimeDefaultGOMAXPROCS
	t.Cleanup(func() { setRuntimeDefaultGOMAXPROCS = original })

	runtime.SetDefaultGOMAXPROCS()
	defaultGOMAXPROCS := runtime.GOMAXPROCS(0)

	calls := 0
	setRuntimeDefaultGOMAXPROCS = func() {
		calls++
		original()
	}

	require.NoError(t, Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 3`)))
	require.Equal(t, 3, runtime.GOMAXPROCS(0))
	require.Zero(t, calls, "setting a positive limit must not restore the runtime default")

	require.NoError(t, Apply(config.MustNewConfigFrom(``)))
	require.Equal(t, 1, calls, "resetting the limit must restore the runtime default")
	require.Equal(t, defaultGOMAXPROCS, runtime.GOMAXPROCS(0), "GOMAXPROCS must be back to the runtime default")
}

// restoreLimits restores the global limits and the runtime GOMAXPROCS value when the test ends.
func restoreLimits(t *testing.T) {
	current.mu.RLock()
	prevCfg := current.cfg
	current.mu.RUnlock()
	prevGoMaxProcs := runtime.GOMAXPROCS(0)
	t.Cleanup(func() {
		current.mu.Lock()
		current.cfg = prevCfg
		current.mu.Unlock()
		runtime.GOMAXPROCS(prevGoMaxProcs)
	})
}

func TestApplyCPU(t *testing.T) {
	t.Run("a change of only the CPU limit does not change GOMAXPROCS", func(t *testing.T) {
		restoreLimits(t)
		require.NoError(t, Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 2`)))
		// A different runtime value shows that Apply does not set it again.
		runtime.GOMAXPROCS(3)

		called := false
		AddLimitsOnChangeCallback(func(new, old LimitsConfig) { called = true }, "cpu-test")
		t.Cleanup(func() { RemoveLimitsOnChangeCallback("cpu-test") })

		require.NoError(t, Apply(config.MustNewConfigFrom(`agent.limits: {go_max_procs: 2, cpu: 50}`)))
		require.False(t, called, "callback must not be called")
		require.Equal(t, 2, GoMaxProcs(), "stored value should be valid")
		require.Equal(t, 3, runtime.GOMAXPROCS(0), "runtime value must not be set again")
	})

	t.Run("an invalid CPU limit rejects the whole config", func(t *testing.T) {
		restoreLimits(t)
		require.NoError(t, Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 2`)))

		require.Error(t, Apply(config.MustNewConfigFrom(`agent.limits: {go_max_procs: 3, cpu: 101}`)))
		require.Equal(t, 2, GoMaxProcs(), "stored value should be valid")
		require.Equal(t, 2, runtime.GOMAXPROCS(0), "actual runtime value should be valid")
	})

}

func TestParseCPU(t *testing.T) {
	cases := []struct {
		name       string
		policy     any
		expErr     bool
		expErrText string
		expPercent int
	}{
		{name: "the limit is disabled if cpu is absent", policy: config.MustNewConfigFrom(`agent.limits.go_max_procs: 2`)},
		// go-ucfg does not call Unpack for a null value, so an empty cpu is the same as no value.
		{name: "the limit is disabled if cpu is empty", policy: config.MustNewConfigFrom(`agent.limits.cpu:`)},
		{name: "the limit is disabled if cpu is null", policy: config.MustNewConfigFrom(`agent.limits.cpu: null`)},
		{
			name:   "the limit is disabled if cpu is nil in a map",
			policy: map[string]any{"agent": map[string]any{"limits": map[string]any{"cpu": nil}}},
		},
		{name: "accepts 1", policy: config.MustNewConfigFrom(`agent.limits.cpu: 1`), expPercent: 1},
		{name: "accepts 50", policy: config.MustNewConfigFrom(`agent.limits.cpu: 50`), expPercent: 50},
		{name: "accepts 100", policy: config.MustNewConfigFrom(`agent.limits.cpu: 100`), expPercent: 100},
		{name: "accepts 50.0", policy: config.MustNewConfigFrom(`agent.limits.cpu: 50.0`), expPercent: 50},
		{name: "accepts 1e2", policy: config.MustNewConfigFrom(`agent.limits.cpu: 1e2`), expPercent: 100},
		{name: "accepts a quoted number", policy: config.MustNewConfigFrom(`agent.limits.cpu: "50"`), expPercent: 50},
		{
			name:       "accepts a map with a JSON number",
			policy:     map[string]any{"agent": map[string]any{"limits": map[string]any{"cpu": float64(50)}}},
			expPercent: 50,
		},
		{name: "rejects 0", policy: config.MustNewConfigFrom(`agent.limits.cpu: 0`), expErr: true, expErrText: "invalid CPU limit 0:"},
		{name: "rejects a quoted 0", policy: config.MustNewConfigFrom(`agent.limits.cpu: "0"`), expErr: true, expErrText: `invalid CPU limit "0":`},
		{name: "rejects 0.0", policy: config.MustNewConfigFrom(`agent.limits.cpu: 0.0`), expErr: true, expErrText: "invalid CPU limit 0:"},
		{name: "rejects a negative number", policy: config.MustNewConfigFrom(`agent.limits.cpu: -1`), expErr: true, expErrText: "invalid CPU limit -1:"},
		{name: "rejects 101", policy: config.MustNewConfigFrom(`agent.limits.cpu: 101`), expErr: true, expErrText: "invalid CPU limit 101:"},
		{name: "rejects 40.5", policy: config.MustNewConfigFrom(`agent.limits.cpu: 40.5`), expErr: true, expErrText: "invalid CPU limit 40.5:"},
		{name: "rejects 50.9", policy: config.MustNewConfigFrom(`agent.limits.cpu: 50.9`), expErr: true, expErrText: "invalid CPU limit 50.9:"},
		{name: "rejects 100.9", policy: config.MustNewConfigFrom(`agent.limits.cpu: 100.9`), expErr: true, expErrText: "invalid CPU limit 100.9:"},
		{name: "rejects 0.9", policy: config.MustNewConfigFrom(`agent.limits.cpu: 0.9`), expErr: true, expErrText: "invalid CPU limit 0.9:"},
		{name: "rejects 1.5", policy: config.MustNewConfigFrom(`agent.limits.cpu: 1.5`), expErr: true, expErrText: "invalid CPU limit 1.5:"},
		{name: "rejects a quoted 40.5", policy: config.MustNewConfigFrom(`agent.limits.cpu: "40.5"`), expErr: true, expErrText: `invalid CPU limit "40.5":`},
		{name: "rejects NaN", policy: config.MustNewConfigFrom(`agent.limits.cpu: .nan`), expErr: true, expErrText: "invalid CPU limit NaN:"},
		{name: "rejects +Inf", policy: config.MustNewConfigFrom(`agent.limits.cpu: .inf`), expErr: true, expErrText: "invalid CPU limit +Inf:"},
		{name: "rejects -Inf", policy: config.MustNewConfigFrom(`agent.limits.cpu: -.inf`), expErr: true, expErrText: "invalid CPU limit -Inf:"},
		{name: "rejects a string", policy: config.MustNewConfigFrom(`agent.limits.cpu: abc`), expErr: true, expErrText: `invalid CPU limit "abc":`},
		{name: "rejects an empty string", policy: config.MustNewConfigFrom(`agent.limits.cpu: ""`), expErr: true, expErrText: `invalid CPU limit "":`},
		{name: "rejects off", policy: config.MustNewConfigFrom(`agent.limits.cpu: off`), expErr: true, expErrText: `invalid CPU limit "off":`},
		{name: "rejects a percent sign", policy: config.MustNewConfigFrom(`agent.limits.cpu: 50%`), expErr: true, expErrText: `invalid CPU limit "50%":`},
		{name: "rejects millicores", policy: config.MustNewConfigFrom(`agent.limits.cpu: 500m`), expErr: true, expErrText: `invalid CPU limit "500m":`},
		{name: "rejects a boolean", policy: config.MustNewConfigFrom(`agent.limits.cpu: true`), expErr: true, expErrText: "invalid CPU limit true:"},
		{
			name:       "rejects a boolean in a map",
			policy:     map[string]any{"agent": map[string]any{"limits": map[string]any{"cpu": true}}},
			expErr:     true,
			expErrText: "invalid CPU limit true:",
		},
		{name: "rejects a list", policy: config.MustNewConfigFrom(`agent.limits.cpu: [50]`), expErr: true},
		{name: "rejects an object", policy: config.MustNewConfigFrom(`agent.limits.cpu.value: 50`), expErr: true},
		{name: "rejects an empty object", policy: config.MustNewConfigFrom(`agent.limits.cpu: {}`), expErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := Parse(tc.policy)
			if tc.expErr {
				require.ErrorContains(t, err, tc.expErrText)
				require.ErrorContains(t, err, "must be a whole percent from 1 to 100")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expPercent, l.CPU.Percent())
		})
	}
}
