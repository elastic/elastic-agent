// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package manager

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/pkg/features"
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

func testAgentInfo(t *testing.T) *info.MockAgent {
	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().AgentID().Return("test-agent-id").Maybe()
	agentInfo.EXPECT().Version().Return("9.6.0").Maybe()
	agentInfo.EXPECT().Snapshot().Return(true).Maybe()
	agentInfo.EXPECT().IsStandalone().Return(false).Maybe()
	agentInfo.EXPECT().Unprivileged().Return(false).Maybe()
	agentInfo.EXPECT().GetTags().Return([]string{"tag1"}).Maybe()
	return agentInfo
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
	require.NoError(t, injectAgentMetadataProcessor(added, input, testAgentInfo(t), "Test-Host"))
	assert.Equal(t, newCfg().ToStringMap(), input.ToStringMap(), "collector config must not be modified")
	assert.Equal(t, map[string]any{
		"processors": map[string]any{
			agentMetadataProcessorID: confmap.NewFromStringMap(
				AgentMetadataProcessorConfig(newAgentMetadata(testAgentInfo(t), "Test-Host"))).ToStringMap(),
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
	require.NoError(t, injectAgentMetadataProcessor(merged, input, testAgentInfo(t), "Test-Host"))
	assert.Equal(t, []any{"batch", agentMetadataProcessorID}, merged.Get("service::pipelines::logs/with_processors::processors"))
	assert.Equal(t, []any{agentMetadataProcessorID}, merged.Get("service::pipelines::logs/already_added::processors"))
	assert.Equal(t, []any{"batch"}, merged.Get("service::pipelines::metrics::processors"))
	assert.True(t, merged.IsSet("processors::batch"), "existing processors must be kept")

	again := confmap.New()
	require.NoError(t, injectAgentMetadataProcessor(again, merged, testAgentInfo(t), "Test-Host"))
	assert.Empty(t, again.ToStringMap(), "nothing must be added once every logs pipeline has the processor")
}

func TestInjectAgentMetadataProcessorNoHostname(t *testing.T) {
	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().AgentID().Return("test-agent-id")
	agentInfo.EXPECT().Version().Return("9.6.0")
	agentInfo.EXPECT().Snapshot().Return(false)
	agentInfo.EXPECT().IsStandalone().Return(false).Maybe()
	agentInfo.EXPECT().Unprivileged().Return(false).Maybe()
	agentInfo.EXPECT().GetTags().Return(nil).Maybe()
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
	require.NoError(t, injectAgentMetadataProcessor(added, cfg, agentInfo, ""))
	expected := AgentMetadataProcessorConfig(newAgentMetadata(agentInfo, ""))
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
	require.NoError(t, injectAgentMetadataProcessor(added, cfg, testAgentInfo(t), "Test-Host"))
	assert.False(t, added.IsSet("processors"), "processor must not be defined when no pipeline uses it")
	require.NoError(t, injectAgentMetadataProcessor(added, nil, testAgentInfo(t), "Test-Host"))
	assert.Empty(t, added.ToStringMap())
}

func TestAgentMetadataProcessorConfig(t *testing.T) {
	t.Run("all fields", func(t *testing.T) {
		meta := testAgentMetadata
		meta.ID = `id-with-"quotes"`
		assert.Equal(t, []string{
			`set(log.body["agent"], {"id": "id-with-\"quotes\"", "version": "9.6.0", "name": "Test-Host", "type": "otelcol"}) where log.body["agent"] == nil`,
			`append(log.body["tags"], values = ["tag1", "tag2"]) where log.body["elastic_agent"] == nil`,
			`set(log.body["elastic_agent"], {"id": "id-with-\"quotes\"", "version": "9.6.0", "snapshot": true}) where log.body["elastic_agent"] == nil`,
		}, statements(t, AgentMetadataProcessorConfig(meta)))
	})

	t.Run("no hostname or tags", func(t *testing.T) {
		meta := testAgentMetadata
		meta.Hostname = ""
		meta.Tags = nil
		assert.Equal(t, []string{
			`set(log.body["agent"], {"id": "test-agent-id", "version": "9.6.0", "type": "otelcol"}) where log.body["agent"] == nil`,
			`set(log.body["elastic_agent"], {"id": "test-agent-id", "version": "9.6.0", "snapshot": true}) where log.body["elastic_agent"] == nil`,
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
	originalValue := features.IncludeTagsInEvents()
	t.Cleanup(func() {
		require.NoError(t, features.Apply(config.MustNewConfigFrom(map[string]any{
			"agent.features.include_tags_in_events.enabled": originalValue,
		})))
	})
	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().AgentID().Return("test-agent-id")
	agentInfo.EXPECT().Version().Return("9.6.0")
	agentInfo.EXPECT().Snapshot().Return(true)
	agentInfo.EXPECT().IsStandalone().Return(false)
	agentInfo.EXPECT().Unprivileged().Return(true)
	agentInfo.EXPECT().GetTags().Return([]string{"tag1"}).Maybe()

	for _, includeTags := range []bool{false, true} {
		t.Run(fmt.Sprintf("include tags %t", includeTags), func(t *testing.T) {
			require.NoError(t, features.Apply(config.MustNewConfigFrom(map[string]any{
				"agent.features.include_tags_in_events.enabled": includeTags,
			})))
			var tags []string
			if includeTags {
				tags = []string{"tag1"}
			}
			assert.Equal(t, AgentMetadata{
				AgentInfo: client.AgentInfo{
					ID:           "test-agent-id",
					Version:      "9.6.0",
					Snapshot:     true,
					ManagedMode:  proto.AgentManagedMode_MANAGED,
					Unprivileged: true,
					Tags:         tags,
				},
				Hostname: "Test-Host",
			}, newAgentMetadata(agentInfo, "Test-Host"))
		})
	}
}
