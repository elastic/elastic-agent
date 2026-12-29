// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package manager

import (
	"fmt"
	"slices"
	"strings"

	"go.opentelemetry.io/collector/confmap"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
)

// agentMetadataProcessorID is the ID of the transform processor injected into the logs pipelines of the
// collector configuration from the policy.
const agentMetadataProcessorID = "transform/_agent-metadata"

// AgentMetadata is the Elastic Agent identity added to bodymap logs by the agent metadata processor.
type AgentMetadata struct {
	client.AgentInfo
	// Hostname is the value of agent.name. Skipped if empty.
	Hostname string
}

// newAgentMetadata returns the identity of the agent described by agentInfo, with the given hostname and tags, which
// can change at runtime and so come from the coordinator rather than agentInfo.
func newAgentMetadata(agentInfo info.Agent, hostname string, tags []string) AgentMetadata {
	return AgentMetadata{
		AgentInfo: client.AgentInfo{
			ID:           agentInfo.AgentID(),
			Version:      agentInfo.Version(),
			Snapshot:     agentInfo.Snapshot(),
			ManagedMode:  runtime.ProtoAgentMode(agentInfo),
			Unprivileged: agentInfo.Unprivileged(),
			Tags:         tags,
		},
		Hostname: hostname,
	}
}

// AgentMetadataProcessorConfig returns the configuration of a transform processor adding the agent and elastic_agent
// sections and the agent tags to logs in the bodymap mapping mode, like libbeat does for Beats inputs.
//
// In the bodymap mapping mode the Elasticsearch exporter writes only the log body, so the fields are set in the
// body. Logs in other mapping modes aren't modified. The mapping mode is resolved the way the exporter does it: the
// elastic.mapping.mode scope attribute if set, otherwise the X-Elastic-Mapping-Mode client metadata, compared
// case-insensitively.
//
// Each section is added as a whole, and only if the body doesn't have any of it yet, so identity set earlier, for
// example by another Elastic Agent before forwarding the logs, is kept. A section counts as present if the body has
// it or any of the fields added to it as a dotted key, such as "agent.id", because Elasticsearch expands dotted keys
// into the same fields, and adding the section would mix two identities or turn a field into an array of both
// values. Tags
// are added together with the elastic_agent section, so logs already handled by an Elastic Agent don't get tags
// from another one.
func AgentMetadataProcessorConfig(meta AgentMetadata) map[string]any {
	agent := []ottlField{
		{"id", ottlString(meta.ID)},
		{"version", ottlString(meta.Version)},
	}
	if meta.Hostname != "" {
		agent = append(agent, ottlField{"name", ottlString(meta.Hostname)})
	}
	agent = append(agent, ottlField{"type", `"otelcol"`})
	elasticAgent := []ottlField{
		{"id", ottlString(meta.ID)},
		{"version", ottlString(meta.Version)},
		{"snapshot", fmt.Sprintf("%t", meta.Snapshot)},
	}

	statements := []any{
		fmt.Sprintf(`set(log.body["agent"], %s) where %s`, ottlMap(agent), sectionMissing("agent", agent)),
	}
	if len(meta.Tags) > 0 {
		tags := make([]string, 0, len(meta.Tags))
		for _, tag := range meta.Tags {
			tags = append(tags, ottlString(tag))
		}
		// Must run before the elastic_agent section is added.
		statements = append(statements, fmt.Sprintf(`append(log.body["tags"], values = [%s]) where %s`,
			strings.Join(tags, ", "), sectionMissing("elastic_agent", elasticAgent)))
	}
	statements = append(statements, fmt.Sprintf(`set(log.body["elastic_agent"], %s) where %s`,
		ottlMap(elasticAgent), sectionMissing("elastic_agent", elasticAgent)))

	// The mapping mode check comes before IsMap on purpose: most logs aren't in bodymap mode, and IsMap formats an
	// error for every non-map body, which makes it several times more expensive than the mode check.
	// The != nil checks short-circuit so ToLowerCase never gets a nil.
	bodymapCondition := `((scope.attributes["elastic.mapping.mode"] != nil and ` +
		`ToLowerCase(scope.attributes["elastic.mapping.mode"]) == "bodymap") or ` +
		`(scope.attributes["elastic.mapping.mode"] == nil and ` +
		`otelcol.client.metadata["x-elastic-mapping-mode"] != nil and ` +
		`ToLowerCase(otelcol.client.metadata["x-elastic-mapping-mode"][0]) == "bodymap")) ` +
		`and IsMap(log.body)`

	return map[string]any{
		"error_mode": "ignore",
		"log_statements": []any{
			map[string]any{
				"context":    "log",
				"conditions": []any{bodymapCondition},
				"statements": statements,
			},
		},
	}
}

// ottlField is a field of an OTTL map literal, with the value as an OTTL literal.
type ottlField struct {
	key   string
	value string
}

// ottlMap returns fields as an OTTL map literal.
func ottlMap(fields []ottlField) string {
	entries := make([]string, 0, len(fields))
	for _, f := range fields {
		entries = append(entries, fmt.Sprintf("%s: %s", ottlString(f.key), f.value))
	}
	return "{" + strings.Join(entries, ", ") + "}"
}

// sectionMissing returns an OTTL condition that is true if the log body has neither section nor any of fields under
// it as a dotted key.
func sectionMissing(section string, fields []ottlField) string {
	conditions := []string{fmt.Sprintf("log.body[%s] == nil", ottlString(section))}
	for _, f := range fields {
		conditions = append(conditions, fmt.Sprintf("log.body[%s] == nil", ottlString(section+"."+f.key)))
	}
	return strings.Join(conditions, " and ")
}

// ottlString returns s as an OTTL string literal.
func ottlString(s string) string {
	// OTTL unquotes string literals with Go escape rules.
	return fmt.Sprintf("%q", s)
}

// injectAgentMetadataProcessor adds the agent metadata processor for meta to config, and appends it to the logs
// pipelines of collectorCfg, which config must already include. Only the pipelines are copied from collectorCfg, as
// the rest of it can be large.
func injectAgentMetadataProcessor(config, collectorCfg *confmap.Conf, meta AgentMetadata) error {
	if collectorCfg == nil {
		return nil
	}
	pipelines, _ := collectorCfg.Get("service::pipelines").(map[string]any)
	updated := map[string]any{}
	for pipelineID, pipelineCfg := range pipelines {
		if signal, _, _ := strings.Cut(pipelineID, "/"); signal != "logs" {
			continue
		}
		pipeline, ok := pipelineCfg.(map[string]any)
		if !ok {
			// Let the collector report the invalid pipeline.
			continue
		}
		var processors []any
		switch p := pipeline["processors"].(type) {
		case nil:
		case []any:
			processors = slices.Clone(p)
		case []string:
			for _, id := range p {
				processors = append(processors, id)
			}
		default:
			// Let the collector report the invalid pipeline.
			continue
		}
		if slices.Contains(processors, any(agentMetadataProcessorID)) {
			continue
		}
		// Last, so the processor sees the same scope attributes and client metadata as the exporter, and keeps
		// the agent sections set by the pipeline's own processors.
		updated[pipelineID] = map[string]any{"processors": append(processors, agentMetadataProcessorID)}
	}
	if len(updated) == 0 {
		return nil
	}
	// Merging replaces the processor lists, with or without the confmap.enableMergeAppendOption feature gate, which
	// only appends to the receiver, exporter and extension lists.
	return config.Merge(confmap.NewFromStringMap(map[string]any{
		"processors": map[string]any{
			agentMetadataProcessorID: AgentMetadataProcessorConfig(meta),
		},
		"service": map[string]any{
			"pipelines": updated,
		},
	}))
}
