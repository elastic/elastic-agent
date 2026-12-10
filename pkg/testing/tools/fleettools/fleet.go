// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package fleettools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"

	"github.com/elastic/beats/v7/pkg/kibana"
)

type EnrollParams struct {
	EnrollmentToken string `json:"api_key"`
	FleetURL        string `json:"fleet_url"`
	PolicyID        string `json:"policy_id"`
}

func GetAgentStatus(ctx context.Context, client *kibana.Client, agentID string) (string, error) {
	agent, err := client.GetAgent(ctx, kibana.GetAgentRequest{ID: agentID})
	if err != nil {
		return "", err
	}
	return agent.Status, nil
}

func GetAgentVersion(ctx context.Context, client *kibana.Client, agentID string) (string, error) {
	agent, err := client.GetAgent(ctx, kibana.GetAgentRequest{ID: agentID})
	if err != nil {
		return "", err
	}
	return agent.Agent.Version, nil
}

func UnEnrollAgent(ctx context.Context, client *kibana.Client, agentID string) error {
	unEnrollAgentReq := kibana.UnEnrollAgentRequest{
		ID:     agentID,
		Revoke: true,
	}
	_, err := client.UnEnrollAgent(ctx, unEnrollAgentReq)
	if err != nil {
		return fmt.Errorf("unable to unenroll agent with ID [%s]: %w", agentID, err)
	}
	return nil
}

func UpgradeAgent(ctx context.Context, client *kibana.Client, agentID, version string, force bool) error {
	upgradeAgentReq := kibana.UpgradeAgentRequest{
		ID:      agentID,
		Version: version,
		Force:   force,
	}
	_, err := client.UpgradeAgent(ctx, upgradeAgentReq)
	if err != nil {
		return fmt.Errorf("unable to upgrade agent with ID [%s]: %w", agentID, err)
	}
	return nil
}

// RollbackAgent requests a rollback for the given agent via the Fleet API.
// TODO: Replace with kibana.Client.RollbackAgent.
func RollbackAgent(ctx context.Context, client *kibana.Client, agentID string) error {
	apiURL := fmt.Sprintf("/api/fleet/agents/%s/rollback", agentID)
	resp, err := client.SendWithContext(ctx, http.MethodPost, apiURL, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("error calling rollback agent API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("rollback agent API returned status %d: %s", resp.StatusCode, body)
	}
	return nil
}

func DefaultURL(ctx context.Context, client *kibana.Client) (string, error) {
	req := kibana.ListFleetServerHostsRequest{}
	resp, err := client.ListFleetServerHosts(ctx, req)
	if err != nil {
		return "", fmt.Errorf("unable to list fleet server hosts: %w", err)
	}

	for _, item := range resp.Items {
		if item.IsDefault {
			hostURLs := item.HostURLs
			if len(hostURLs) > 0 {
				return hostURLs[0], nil
			}
		}
	}

	return "", errors.New("unable to determine default fleet server URL")
}

func SwitchAgentToUnprivileged(ctx context.Context, client *kibana.Client, agentID string) error {
	userInfo := struct {
		Groupname string `json:"groupname"`
		Password  string `json:"password"`
		Username  string `json:"username"`
	}{
		Username:  "",
		Groupname: "",
		Password:  "",
	}
	privilegeLevelChangeReq := kibana.AgentPrivilegeLevelChangeRequest{
		UserInfo: &userInfo,
	}
	err := client.AgentPrivilegeLevelChange(ctx, agentID, privilegeLevelChangeReq)
	if err != nil {
		return fmt.Errorf("unable to change privilege level for agent with ID [%s]: %w", agentID, err)
	}
	return nil
}

// NewEnrollParams creates a new policy with monitoring logs and metrics,
// an enrollment token and returns an EnrollParams with the information to enroll
// an agent. If an error happens, it returns nil and a non-nil error.
func NewEnrollParams(ctx context.Context, client *kibana.Client) (*EnrollParams, error) {
	policyUUID := uuid.Must(uuid.NewV4()).String()
	policy := kibana.AgentPolicy{
		Name:        "test-policy-" + policyUUID,
		Namespace:   "default",
		Description: "Test policy " + policyUUID,
		MonitoringEnabled: []kibana.MonitoringEnabledOption{
			kibana.MonitoringEnabledLogs,
			kibana.MonitoringEnabledMetrics,
		},
	}

	policyResp, err := client.CreatePolicy(ctx, policy)
	if err != nil {
		return nil, fmt.Errorf("failed creating policy: %w", err)
	}

	createEnrollmentApiKeyReq := kibana.CreateEnrollmentAPIKeyRequest{
		PolicyID: policyResp.ID,
	}
	enrollmentToken, err := client.CreateEnrollmentAPIKey(ctx, createEnrollmentApiKeyReq)
	if err != nil {
		return nil, fmt.Errorf("failed creating enrollment API key: %w", err)
	}

	fleetServerURL, err := DefaultURL(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("failed getting Fleet Server URL: %w", err)
	}

	return &EnrollParams{
		EnrollmentToken: enrollmentToken.APIKey,
		FleetURL:        fleetServerURL,
		PolicyID:        policyResp.ID,
	}, nil
}

// OutputPreset is a Fleet Elasticsearch output prefermance preset value.
// See https://www.elastic.co/docs/reference/fleet/es-output-settings#es-output-settings-performance-tuning-settings
type OutputPreset string

const (
	// DefaultFleetOutputID is the well-known ID of the default Fleet Elasticsearch
	// output, as defined in the Kibana Fleet plugin source:
	// x-pack/platform/plugins/shared/fleet/common/constants/output.ts
	DefaultFleetOutputID = "fleet-default-output"

	// OutputPresetLatency lowers the output flush timeout from the default 10s to 1s. Prefer it in all tests.
	OutputPresetLatency    OutputPreset = "latency"
	OutputPresetBalanced   OutputPreset = "balanced"
	OutputPresetCustom     OutputPreset = "custom"
	OutputPresetThroughput OutputPreset = "throughput"
	OutputPresetScale      OutputPreset = "scale"
)

<<<<<<< HEAD
// UpdateESOutputPreset updates the Fleet Elasticsearch output with the given ID
// to use the given preset. Use DefaultFleetOutputID to target the default output
// and OutputPresetLatency to lower the flush interval from 10s to 1s, which
// speeds up tests that poll Elasticsearch for ingested data.
//
// Call this before enrolling the agent so that the preset is in effect from the
// agent's first check-in, avoiding an extra policy revision bump mid-test.
func UpdateESOutputPreset(ctx context.Context, client *kibana.Client, outputID string, preset OutputPreset) error {
	updateBytes, err := json.Marshal(map[string]any{"preset": preset})
	if err != nil {
		return fmt.Errorf("marshaling Fleet output update: %w", err)
	}
=======
// ElasticsearchOutputSettings contains settings of a Fleet Elasticsearch output.
type ElasticsearchOutputSettings struct {
	Preset     OutputPreset `json:"preset,omitempty"`
	ConfigYAML string       `json:"config_yaml,omitempty"`
}

// CreateESOutputLikeDefault creates a non-default Fleet Elasticsearch output
// that points to the same cluster as the default output, with the given
// settings, and returns its ID. Tests that need other output settings set the ID
// on their own policy, because the default output is shared by all tests and
// updating it creates a new revision of every policy that uses it.
//
// The output is not deleted: Fleet refuses to delete an output that a policy
// uses, and tests do not delete their policies.
func CreateESOutputLikeDefault(ctx context.Context, client *kibana.Client, settings ElasticsearchOutputSettings) (string, error) {
	// The name is also the ID, so a request that is retried after its response
	// was lost finds the output it already created.
	name := "test_output_" + strings.ReplaceAll(uuid.Must(uuid.NewV4()).String(), "-", "_")
>>>>>>> e6ad8b1 (Stop integration tests from changing each other's policy revisions (#18270))

	resp, err := client.SendWithContext(ctx, http.MethodGet, "/api/fleet/outputs/"+DefaultFleetOutputID, nil, nil, nil)
	if err != nil {
		return "", fmt.Errorf("getting the default Fleet output: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading the default Fleet output: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("getting the default Fleet output returned status %d: %s", resp.StatusCode, body)
	}

	var def struct {
		Item map[string]any `json:"item"`
	}
	if err := json.Unmarshal(body, &def); err != nil {
		return "", fmt.Errorf("decoding the default Fleet output: %w", err)
	}

	newOutput := map[string]any{
		"id":                    name,
		"name":                  name,
		"type":                  "elasticsearch",
		"is_default":            false,
		"is_default_monitoring": false,
	}
	// Connection settings that must match the default output for the agent to reach the cluster.
	for _, key := range []string{"hosts", "ca_trusted_fingerprint", "ssl", "proxy_id"} {
		if v, ok := def.Item[key]; ok && v != nil {
			newOutput[key] = v
		}
	}
	if settings.Preset != "" {
		newOutput["preset"] = settings.Preset
	}
	if settings.ConfigYAML != "" {
		newOutput["config_yaml"] = settings.ConfigYAML
	}

	if err := postOutput(ctx, client, newOutput); err != nil {
		// The output can exist even if the response was lost.
		checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if exists, getErr := outputExists(checkCtx, client, name); getErr != nil || !exists {
			return "", fmt.Errorf("creating Fleet output %s: %w", name, err)
		}
	}
	return name, nil
}

func postOutput(ctx context.Context, client *kibana.Client, output map[string]any) error {
	reqBytes, err := json.Marshal(output)
	if err != nil {
		return fmt.Errorf("marshaling the output: %w", err)
	}
	resp, err := client.SendWithContext(ctx, http.MethodPost, "/api/fleet/outputs", nil, nil, bytes.NewReader(reqBytes))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d: %s", resp.StatusCode, body)
	}
	return nil
}
<<<<<<< HEAD
=======

func outputExists(ctx context.Context, client *kibana.Client, outputID string) (bool, error) {
	resp, err := client.SendWithContext(ctx, http.MethodGet, "/api/fleet/outputs/"+outputID, nil, nil, nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK, nil
}

// AssignOutputLikeDefault creates an output with CreateESOutputLikeDefault and
// sets it as the data and monitoring output of the policy, which must not be
// created yet.
func AssignOutputLikeDefault(ctx context.Context, client *kibana.Client, policy *kibana.AgentPolicy, settings ElasticsearchOutputSettings) error {
	outputID, err := CreateESOutputLikeDefault(ctx, client, settings)
	if err != nil {
		return err
	}
	policy.DataOutputID, policy.MonitoringOutputID = outputID, outputID
	return nil
}
>>>>>>> e6ad8b1 (Stop integration tests from changing each other's policy revisions (#18270))
