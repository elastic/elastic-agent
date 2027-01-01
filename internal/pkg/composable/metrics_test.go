// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package composable

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/monitoring"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	corecomp "github.com/elastic/elastic-agent/internal/pkg/core/composable"
	"github.com/elastic/elastic-agent/pkg/core/logger"
)

func TestContextProviderStateMetrics(t *testing.T) {
	reg := monitoring.NewRegistry()
	m := newContextProviderMetrics(reg, "host")
	state := &contextProviderState{signal: make(chan bool, 1), metrics: m}

	require.NoError(t, state.Set(map[string]any{"a": "1"}))
	require.NoError(t, state.Set(map[string]any{"a": "1"})) // unchanged
	require.NoError(t, state.Set(map[string]any{"a": "2"}))
	state.Signal()

	require.EqualValues(t, 2, m.updated.Get())
	require.EqualValues(t, 1, m.unchanged.Get())
	require.EqualValues(t, 1, m.signals.Get())
	require.NotZero(t, m.lastChange.Get())
	require.NotNil(t, reg.GetRegistry("composable.context.host"))
}

func TestDynamicProviderStateMetrics(t *testing.T) {
	reg := monitoring.NewRegistry()
	m := newDynamicProviderMetrics(reg, "kubernetes")
	state := &dynamicProviderState{
		mappings: map[string]dynamicProviderMapping{},
		signal:   make(chan bool, 1),
		metrics:  m,
	}

	require.NoError(t, state.AddOrUpdate("pod1", 0, map[string]any{"a": "1"}, nil))
	require.NoError(t, state.AddOrUpdate("pod1", 0, map[string]any{"a": "1"}, nil)) // unchanged
	require.NoError(t, state.AddOrUpdate("pod1", 0, map[string]any{"a": "2"}, nil)) // updated
	require.NoError(t, state.AddOrUpdate("pod2", 0, map[string]any{"a": "1"}, nil))
	state.Remove("pod1")
	state.Remove("missing") // no-op

	require.EqualValues(t, 2, m.added.Get())
	require.EqualValues(t, 1, m.updated.Get())
	require.EqualValues(t, 1, m.removed.Get())
	require.EqualValues(t, 1, m.unchanged.Get())
	require.EqualValues(t, 1, m.mappings.Get())
	require.NotZero(t, m.lastChange.Get())
	require.NotNil(t, reg.GetRegistry("composable.dynamic.kubernetes"))
}

func TestProviderMetricsNilReceiver(t *testing.T) {
	var d *dynamicProviderMetrics
	require.NotPanics(t, func() {
		d.onAdd(1, 1)
		d.onUpdate(1)
		d.onRemove(1, 0)
		d.onUnchanged()
		d.onRestart()
	})
	var c *contextProviderMetrics
	require.NotPanics(t, func() {
		c.onUpdate(1)
		c.onUnchanged()
		c.onSignal(1)
		c.onRestart()
	})
}

func TestNewProviderMetricsReplacesPrevious(t *testing.T) {
	reg := monitoring.NewRegistry()
	d := newDynamicProviderMetrics(reg, "p")
	d.onAdd(1, 1)
	d = newDynamicProviderMetrics(reg, "p")
	require.Zero(t, d.added.Get())
	c := newContextProviderMetrics(reg, "p")
	c.onUpdate(1)
	c = newContextProviderMetrics(reg, "p")
	require.Zero(t, c.updated.Get())
}

type failingRunDynamicProvider struct{}

func (failingRunDynamicProvider) Run(DynamicProviderComm) error { return errors.New("run failed") }

func providerRestarts(t *testing.T, kind, name string) uint64 {
	t.Helper()
	reg := monitoring.GetNamespace("stats").GetRegistry().GetRegistry("composable." + kind + "." + name)
	require.NotNil(t, reg)
	v, ok := reg.Get("restarts").(*monitoring.Uint)
	require.True(t, ok)
	return v.Get()
}

func TestProviderRestartsAreCounted(t *testing.T) {
	log, err := logger.New("", false)
	require.NoError(t, err)
	c := &controller{logger: log, restartInterval: time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()

	t.Run("context provider build failure", func(t *testing.T) {
		c.startContextProvider(ctx, &wg, make(chan fetchProvider, 1), make(chan bool, 1), "metrics_ctx_fail", contextProvider{
			builder: func(*logger.Logger, *config.Config, bool) (corecomp.ContextProvider, error) {
				return nil, errors.New("build failed")
			},
		})
		require.Eventually(t, func() bool { return providerRestarts(t, "context", "metrics_ctx_fail") >= 2 }, 5*time.Second, time.Millisecond)
	})

	t.Run("dynamic provider build failure", func(t *testing.T) {
		c.startDynamicProvider(ctx, &wg, make(chan bool, 1), "metrics_dyn_build_fail", dynamicProvider{
			builder: func(*logger.Logger, *config.Config, bool) (DynamicProvider, error) {
				return nil, errors.New("build failed")
			},
		})
		require.Eventually(t, func() bool { return providerRestarts(t, "dynamic", "metrics_dyn_build_fail") >= 2 }, 5*time.Second, time.Millisecond)
	})

	t.Run("dynamic provider run failure", func(t *testing.T) {
		c.startDynamicProvider(ctx, &wg, make(chan bool, 1), "metrics_dyn_run_fail", dynamicProvider{
			builder: func(*logger.Logger, *config.Config, bool) (DynamicProvider, error) {
				return failingRunDynamicProvider{}, nil
			},
		})
		require.Eventually(t, func() bool { return providerRestarts(t, "dynamic", "metrics_dyn_run_fail") >= 2 }, 5*time.Second, time.Millisecond)
	})
}
