// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package application

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
)

func TestBrowserHomeModifier(t *testing.T) {
	t.Setenv("HOME", "/agent-home")
	command := &component.CommandSpec{Env: []component.CommandEnvSpec{
		{Name: "KEEP", Value: "value"}, {Name: "HOME", Value: "/old-home"},
	}}
	browser := &component.InputRuntimeSpec{InputType: "synthetics/browser", Spec: component.InputSpec{Command: command}}
	http := &component.InputRuntimeSpec{InputType: "synthetics/http", Spec: component.InputSpec{Command: command}}
	log, _ := loggertest.New(t.Name())
	modifier := browserHomeModifier(log, "/browser-home")
	for range 2 { // Regenerating the model on a policy update must reapply the override.
		comps := []component.Component{{InputSpec: browser}, {InputSpec: http}, {}}
		got, err := modifier(comps, nil)
		require.NoError(t, err)
		want := []component.CommandEnvSpec{{Name: "KEEP", Value: "value"}, {Name: "HOME", Value: "/browser-home"}}
		assert.Equal(t, want, got[0].InputSpec.Spec.Command.Env)
		assert.Same(t, http, got[1].InputSpec)
		assert.Nil(t, got[2].InputSpec)
		assert.Equal(t, "/old-home", command.Env[1].Value, "shared spec must remain unchanged")
		got, err = modifier(got, nil)
		require.NoError(t, err)
		assert.Equal(t, want, got[0].InputSpec.Spec.Command.Env, "applying twice must not duplicate HOME")
	}
	assert.Equal(t, "/agent-home", os.Getenv("HOME"))
}

// The HOME override is a process environment variable: a monitor running in the
// collector would never see it.
func TestBrowserHomeModifierRunsBrowserInProcessRuntime(t *testing.T) {
	spec := func(inputType string) *component.InputRuntimeSpec {
		return &component.InputRuntimeSpec{InputType: inputType, Spec: component.InputSpec{Command: &component.CommandSpec{}}}
	}
	comps := []component.Component{
		{InputSpec: spec("synthetics/browser"), RuntimeManager: component.OtelRuntimeManager},
		{InputSpec: spec("synthetics/http"), RuntimeManager: component.OtelRuntimeManager},
	}
	log, logs := loggertest.New(t.Name())
	got, err := browserHomeModifier(log, "/browser-home")(comps, nil)
	require.NoError(t, err)
	assert.Equal(t, component.ProcessRuntimeManager, got[0].RuntimeManager)
	assert.Equal(t, component.OtelRuntimeManager, got[1].RuntimeManager)
	assert.Equal(t, 1, logs.FilterMessageSnippet("switching to process runtime").Len())
}
