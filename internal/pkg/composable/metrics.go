// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package composable

import (
	"github.com/elastic/beats/v7/pkg/monitoring"
)

// contextProviderMetrics tracks how often the mapping of a context provider changes.
//
// All methods are safe to call on a nil receiver, which makes the metrics optional.
type contextProviderMetrics struct {
	// updated counts Set calls that changed the mapping and triggered a new set of variables.
	updated *monitoring.Uint
	// unchanged counts Set calls that carried the same mapping and so were dropped.
	unchanged *monitoring.Uint
	// signals counts Signal calls made by fetch providers to request a refetch.
	signals *monitoring.Uint
	// restarts counts how often the provider failed to build or run and was restarted.
	restarts *monitoring.Uint
	// lastChange is the unix time in milliseconds of the last change or signal.
	lastChange *monitoring.Int
}

// newContextProviderMetrics creates the metrics for the named provider, exposed under
// `composable.context.<name>` of the parent registry. Any previous metrics with the same name are replaced.
func newContextProviderMetrics(parent *monitoring.Registry, name string) *contextProviderMetrics {
	root := parent.GetOrCreateRegistry("composable.context")
	root.Remove(name)
	reg := root.GetOrCreateRegistry(name)
	return &contextProviderMetrics{
		updated:    monitoring.NewUint(reg, "updated"),
		unchanged:  monitoring.NewUint(reg, "unchanged"),
		signals:    monitoring.NewUint(reg, "signals"),
		restarts:   monitoring.NewUint(reg, "restarts"),
		lastChange: monitoring.NewInt(reg, "last_change_ms"),
	}
}

func (m *contextProviderMetrics) onUpdate(now int64) {
	if m == nil {
		return
	}
	m.updated.Inc()
	m.lastChange.Set(now)
}

func (m *contextProviderMetrics) onUnchanged() {
	if m == nil {
		return
	}
	m.unchanged.Inc()
}

func (m *contextProviderMetrics) onSignal(now int64) {
	if m == nil {
		return
	}
	m.signals.Inc()
	m.lastChange.Set(now)
}

func (m *contextProviderMetrics) onRestart() {
	if m == nil {
		return
	}
	m.restarts.Inc()
}

// dynamicProviderMetrics tracks how often the mappings of a dynamic provider change.
//
// All methods are safe to call on a nil receiver, which makes the metrics optional.
type dynamicProviderMetrics struct {
	reg *monitoring.Registry

	// mappings is the current number of mappings held by the provider.
	mappings *monitoring.Int
	// added counts mappings that were added with a new ID.
	added *monitoring.Uint
	// updated counts mappings whose content changed for an existing ID.
	updated *monitoring.Uint
	// removed counts mappings that were removed.
	removed *monitoring.Uint
	// unchanged counts AddOrUpdate calls that did not change anything and so
	// did not trigger a new set of variables.
	unchanged *monitoring.Uint
	// restarts counts how often the provider failed to build or run and was restarted.
	restarts *monitoring.Uint
	// lastChange is the unix time in milliseconds of the last add, update or remove.
	lastChange *monitoring.Int
}

// newDynamicProviderMetrics creates the metrics for the named provider in the parent registry. They are
// exposed under `composable.dynamic.<name>` of the registry. Any previous metrics with the same
// name are replaced, so a provider that is restarted starts again from zero.
func newDynamicProviderMetrics(parent *monitoring.Registry, name string) *dynamicProviderMetrics {
	root := parent.GetOrCreateRegistry("composable.dynamic")
	root.Remove(name)
	reg := root.GetOrCreateRegistry(name)
	return &dynamicProviderMetrics{
		reg:        reg,
		mappings:   monitoring.NewInt(reg, "mappings"),
		added:      monitoring.NewUint(reg, "added"),
		updated:    monitoring.NewUint(reg, "updated"),
		removed:    monitoring.NewUint(reg, "removed"),
		unchanged:  monitoring.NewUint(reg, "unchanged"),
		restarts:   monitoring.NewUint(reg, "restarts"),
		lastChange: monitoring.NewInt(reg, "last_change_ms"),
	}
}

func (m *dynamicProviderMetrics) onAdd(now int64, count int) {
	if m == nil {
		return
	}
	m.added.Inc()
	m.mappings.Set(int64(count))
	m.lastChange.Set(now)
}

func (m *dynamicProviderMetrics) onUpdate(now int64) {
	if m == nil {
		return
	}
	m.updated.Inc()
	m.lastChange.Set(now)
}

func (m *dynamicProviderMetrics) onRemove(now int64, count int) {
	if m == nil {
		return
	}
	m.removed.Inc()
	m.mappings.Set(int64(count))
	m.lastChange.Set(now)
}

func (m *dynamicProviderMetrics) onUnchanged() {
	if m == nil {
		return
	}
	m.unchanged.Inc()
}

func (m *dynamicProviderMetrics) onRestart() {
	if m == nil {
		return
	}
	m.restarts.Inc()
}
