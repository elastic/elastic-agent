// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package translate

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"

	"github.com/elastic/elastic-agent/pkg/component"
)

// Actions are routed by receiver name, so the names derived for a unit must be
// the ones the collector config uses.
func TestReceiverNamesForUnit(t *testing.T) {
	inputUnit := func(inputID string, streamIDs ...string) component.Unit {
		streams := make([]any, 0, len(streamIDs))
		for _, id := range streamIDs {
			streams = append(streams, map[string]any{
				"id":          id,
				"data_stream": map[string]any{"dataset": "generic"},
			})
		}
		return component.Unit{
			ID:   "cel-default-" + inputID,
			Type: client.UnitTypeInput,
			Config: component.MustExpectedConfig(map[string]any{
				"id":      inputID,
				"type":    "cel",
				"streams": streams,
			}),
		}
	}
	newComponent := func(singleReceiver bool) component.Component {
		return component.Component{
			ID:             "cel-default",
			InputType:      "cel",
			OutputType:     "elasticsearch",
			OutputName:     "default",
			RuntimeManager: component.OtelRuntimeManager,
			InputSpec: &component.InputRuntimeSpec{
				BinaryName: "elastic-otel-collector",
				Spec: component.InputSpec{
					Name:           "cel",
					SingleReceiver: singleReceiver,
					Command:        &component.CommandSpec{Args: []string{"filebeat"}},
				},
			},
			// The ID of the first input is a prefix of the second.
			Units: []component.Unit{
				inputUnit("connector-a", "stream-1"),
				inputUnit("connector-a-b", "stream-1", "stream/2"),
			},
		}
	}

	t.Run("one receiver per stream", func(t *testing.T) {
		comp := newComponent(false)
		configured, err := getReceiversConfigForComponent(&comp, nil, nil)
		require.NoError(t, err)

		first, err := ReceiverNamesForUnit(&comp, comp.Units[0])
		require.NoError(t, err)
		second, err := ReceiverNamesForUnit(&comp, comp.Units[1])
		require.NoError(t, err)

		assert.Len(t, first, 1)
		assert.Len(t, second, 2)
		assert.ElementsMatch(t, slices.Collect(maps.Keys(configured)), slices.Concat(first, second))
	})

	t.Run("single receiver", func(t *testing.T) {
		comp := newComponent(true)
		configured, err := getReceiversConfigForComponent(&comp, nil, nil)
		require.NoError(t, err)

		for _, unit := range comp.Units {
			names, err := ReceiverNamesForUnit(&comp, unit)
			require.NoError(t, err)
			assert.Equal(t, slices.Collect(maps.Keys(configured)), names)
		}
	})

	// Such an input is translated to a single stream named after the input.
	t.Run("input without streams", func(t *testing.T) {
		comp := newComponent(false)
		comp.Units = []component.Unit{{
			ID:     "cel-default-connector-a",
			Type:   client.UnitTypeInput,
			Config: component.MustExpectedConfig(map[string]any{"id": "connector-a", "type": "filestream", "paths": []any{"/tmp/a.log"}}),
		}}
		comp.InputType = "filestream" // the only type that supports this
		configured, err := getReceiversConfigForComponent(&comp, nil, nil)
		require.NoError(t, err)

		names, err := ReceiverNamesForUnit(&comp, comp.Units[0])
		require.NoError(t, err)
		assert.Equal(t, slices.Collect(maps.Keys(configured)), names)
	})

	// The component runs a no-op receiver, which must not be offered for actions.
	t.Run("all streams disabled", func(t *testing.T) {
		comp := newComponent(false)
		comp.Units = []component.Unit{inputUnit("connector-a")}
		configured, err := getReceiversConfigForComponent(&comp, nil, nil)
		require.NoError(t, err)

		names, err := ReceiverNamesForUnit(&comp, comp.Units[0])
		require.NoError(t, err)
		for _, name := range names {
			assert.NotContains(t, configured, name)
		}
	})
}
