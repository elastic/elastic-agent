// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package manager

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
)

var testAgentMetadata = AgentMetadata{
	AgentInfo: client.AgentInfo{
		ID:       "test-agent-id",
		Version:  "9.6.0",
		Snapshot: true,
		Tags:     []string{"tag1", "tag2"},
	},
	Hostname: "Test-Host",
}

func TestInjectAgentMetadataProcessor(t *testing.T) {
	newCfg := func() *confmap.Conf {
		return confmap.NewFromStringMap(map[string]any{
			"receivers": map[string]any{"nop": map[string]any{}},
			"processors": map[string]any{
				"batch": map[string]any{},
			},
			"exporters": map[string]any{"nop": map[string]any{}},
			"service": map[string]any{
				"pipelines": map[string]any{
					"logs": map[string]any{
						"receivers": []any{"nop"},
						"exporters": []any{"nop"},
					},
					"logs/with_processors": map[string]any{
						"receivers":  []any{"nop"},
						"processors": []any{"batch"},
						"exporters":  []any{"nop"},
					},
					"logs/typed": map[string]any{
						"receivers":  []string{"nop"},
						"processors": []string{"batch"},
						"exporters":  []string{"nop"},
					},
					"logs/already_added": map[string]any{
						"receivers":  []any{"nop"},
						"processors": []any{agentMetadataProcessorID},
						"exporters":  []any{"nop"},
					},
					"metrics": map[string]any{
						"receivers":  []any{"nop"},
						"processors": []any{"batch"},
						"exporters":  []any{"nop"},
					},
					"traces/foo": map[string]any{
						"receivers": []any{"nop"},
						"exporters": []any{"nop"},
					},
				},
			},
		})
	}
	input := newCfg()

	// Injecting into an empty config shows what's added: only the processor and the processor lists of the logs
	// pipelines that don't have it yet.
	added := confmap.New()
	require.NoError(t, injectAgentMetadataProcessor(added, input, testAgentMetadata))
	assert.Equal(t, newCfg().ToStringMap(), input.ToStringMap(), "collector config must not be modified")
	assert.Equal(t, map[string]any{
		"processors": map[string]any{
			agentMetadataProcessorID: confmap.NewFromStringMap(
				AgentMetadataProcessorConfig(testAgentMetadata)).ToStringMap(),
		},
		"service": map[string]any{
			"pipelines": map[string]any{
				"logs":                 map[string]any{"processors": []any{agentMetadataProcessorID}},
				"logs/with_processors": map[string]any{"processors": []any{"batch", agentMetadataProcessorID}},
				"logs/typed":           map[string]any{"processors": []any{"batch", agentMetadataProcessorID}},
			},
		},
	}, added.ToStringMap())

	merged := newCfg()
	require.NoError(t, injectAgentMetadataProcessor(merged, input, testAgentMetadata))
	assert.Equal(t, []any{"batch", agentMetadataProcessorID}, merged.Get("service::pipelines::logs/with_processors::processors"))
	assert.Equal(t, []any{agentMetadataProcessorID}, merged.Get("service::pipelines::logs/already_added::processors"))
	assert.Equal(t, []any{"batch"}, merged.Get("service::pipelines::metrics::processors"))
	assert.True(t, merged.IsSet("processors::batch"), "existing processors must be kept")

	again := confmap.New()
	require.NoError(t, injectAgentMetadataProcessor(again, merged, testAgentMetadata))
	assert.Empty(t, again.ToStringMap(), "nothing must be added once every logs pipeline has the processor")
}

func TestInjectAgentMetadataProcessorNoHostname(t *testing.T) {
	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().AgentID().Return("test-agent-id")
	agentInfo.EXPECT().Version().Return("9.6.0")
	agentInfo.EXPECT().Snapshot().Return(false)
	agentInfo.EXPECT().IsStandalone().Return(false).Maybe()
	agentInfo.EXPECT().Unprivileged().Return(false).Maybe()
	cfg := confmap.NewFromStringMap(map[string]any{
		"service": map[string]any{
			"pipelines": map[string]any{
				"logs": map[string]any{
					"receivers": []any{"nop"},
					"exporters": []any{"nop"},
				},
			},
		},
	})

	added := confmap.New()
	meta := newAgentMetadata(agentInfo, "", nil)
	require.NoError(t, injectAgentMetadataProcessor(added, cfg, meta))
	expected := AgentMetadataProcessorConfig(meta)
	assert.Equal(t, confmap.NewFromStringMap(expected).ToStringMap(), added.Get("processors::"+agentMetadataProcessorID),
		"agent.name must be skipped when the hostname is unknown")
}

func TestInjectAgentMetadataProcessorNoLogsPipelines(t *testing.T) {
	cfg := confmap.NewFromStringMap(map[string]any{
		"receivers": map[string]any{"nop": map[string]any{}},
		"exporters": map[string]any{"nop": map[string]any{}},
		"service": map[string]any{
			"pipelines": map[string]any{
				"metrics": map[string]any{
					"receivers": []any{"nop"},
					"exporters": []any{"nop"},
				},
			},
		},
	})

	added := confmap.New()
	require.NoError(t, injectAgentMetadataProcessor(added, cfg, testAgentMetadata))
	assert.False(t, added.IsSet("processors"), "processor must not be defined when no pipeline uses it")
	require.NoError(t, injectAgentMetadataProcessor(added, nil, testAgentMetadata))
	assert.Empty(t, added.ToStringMap())
}

func TestAgentMetadataProcessorConfig(t *testing.T) {
	const (
		agentMissing = ` where log.body["agent"] == nil and log.body["agent.id"] == nil and ` +
			`log.body["agent.version"] == nil and log.body["agent.name"] == nil and log.body["agent.type"] == nil`
		agentMissingNoName = ` where log.body["agent"] == nil and log.body["agent.id"] == nil and ` +
			`log.body["agent.version"] == nil and log.body["agent.type"] == nil`
		elasticAgentMissing = ` where log.body["elastic_agent"] == nil and log.body["elastic_agent.id"] == nil and ` +
			`log.body["elastic_agent.version"] == nil and log.body["elastic_agent.snapshot"] == nil`
	)

	t.Run("all fields", func(t *testing.T) {
		meta := testAgentMetadata
		meta.ID = `id-with-"quotes"`
		assert.Equal(t, []string{
			`set(log.body["agent"], {"id": "id-with-\"quotes\"", "version": "9.6.0", "name": "Test-Host", "type": "otelcol"})` + agentMissing,
			`append(log.body["tags"], values = ["tag1", "tag2"])` + elasticAgentMissing,
			`set(log.body["elastic_agent"], {"id": "id-with-\"quotes\"", "version": "9.6.0", "snapshot": true})` + elasticAgentMissing,
		}, statements(t, AgentMetadataProcessorConfig(meta)))
	})

	t.Run("no hostname or tags", func(t *testing.T) {
		meta := testAgentMetadata
		meta.Hostname = ""
		meta.Tags = nil
		assert.Equal(t, []string{
			`set(log.body["agent"], {"id": "test-agent-id", "version": "9.6.0", "type": "otelcol"})` + agentMissingNoName,
			`set(log.body["elastic_agent"], {"id": "test-agent-id", "version": "9.6.0", "snapshot": true})` + elasticAgentMissing,
		}, statements(t, AgentMetadataProcessorConfig(meta)))
	})
}

func statements(t *testing.T, cfg map[string]any) []string {
	t.Helper()
	groups, ok := cfg["log_statements"].([]any)
	require.True(t, ok)
	require.Len(t, groups, 1, "only log bodies may be modified")
	var out []string
	for _, s := range groups[0].(map[string]any)["statements"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

func TestNewAgentMetadata(t *testing.T) {
	// The tags come from the coordinator, so agentInfo must not be asked for them.
	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().AgentID().Return("test-agent-id")
	agentInfo.EXPECT().Version().Return("9.6.0")
	agentInfo.EXPECT().Snapshot().Return(true)
	agentInfo.EXPECT().IsStandalone().Return(false)
	agentInfo.EXPECT().Unprivileged().Return(true)

	assert.Equal(t, AgentMetadata{
		AgentInfo: client.AgentInfo{
			ID:           "test-agent-id",
			Version:      "9.6.0",
			Snapshot:     true,
			ManagedMode:  proto.AgentManagedMode_MANAGED,
			Unprivileged: true,
			Tags:         []string{"tag1"},
		},
		Hostname: "Test-Host",
	}, newAgentMetadata(agentInfo, "Test-Host", []string{"tag1"}))
}
