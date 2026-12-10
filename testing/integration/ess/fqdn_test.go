// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package ess

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/kibana"
	atesting "github.com/elastic/elastic-agent/pkg/testing"
	"github.com/elastic/elastic-agent/pkg/testing/define"
	"github.com/elastic/elastic-agent/pkg/testing/tools"
	"github.com/elastic/elastic-agent/pkg/testing/tools/fleettools"
	"github.com/elastic/elastic-agent/pkg/testing/tools/testcontext"
	"github.com/elastic/elastic-agent/testing/integration"
	"github.com/elastic/go-elasticsearch/v9"
)

func TestFQDN(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.FQDN,
		OS: []define.OS{
			{Type: define.Linux},
		},
		Stack: &define.Stack{},
		Local: false,
		Sudo:  true,
	})

	agentFixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	externalIP, err := getExternalIP()
	require.NoError(t, err)

	// Save original /etc/hosts so we can restore it at the end of each test
	origEtcHosts, err := getEtcHosts()
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, context.Background(), time.Now().Add(10*time.Minute))
	defer cancel()

	// Save original hostname so we can restore it at the end of each test
	origHostname, err := getHostname(ctx)
	require.NoError(t, err)

	kibClient := info.KibanaClient

	shortName := strings.ToLower(randStr(6))
	fqdn := shortName + ".baz.io"
	t.Logf("Set FQDN on host to %s", fqdn)
	err = setHostFQDN(ctx, origEtcHosts, externalIP, fqdn, t.Log)
	require.NoError(t, err)

	t.Log("Enroll agent in Fleet with a test policy")
	createPolicyReq := kibana.AgentPolicy{
		Name:        "test-policy-fqdn-" + strings.ReplaceAll(fqdn, ".", "-"),
		Namespace:   info.Namespace,
		Description: fmt.Sprintf("Test policy for FQDN E2E test (%s)", fqdn),
		MonitoringEnabled: []kibana.MonitoringEnabledOption{
			kibana.MonitoringEnabledLogs,
			kibana.MonitoringEnabledMetrics,
		},
		AgentFeatures: []map[string]interface{}{
			{
				"name":    "fqdn",
				"enabled": false,
			},
		},
	}
	installOpts := atesting.InstallOpts{
		NonInteractive: true,
		Force:          true,
	}
<<<<<<< HEAD
	require.NoError(t, fleettools.UpdateESOutputPreset(ctx, kibClient, fleettools.DefaultFleetOutputID, fleettools.OutputPresetLatency))
=======

	require.NoError(t, fleettools.AssignOutputLikeDefault(ctx, kibClient, &createPolicyReq, fleettools.ElasticsearchOutputSettings{Preset: fleettools.OutputPresetLatency}))

	// Capture startedAt before the agent starts so the @timestamp filter in
	// verifyHostNameInIndices includes the startup monitoring log burst.
	// InstallAgentWithPolicy waits for Kibana Fleet to confirm the agent is
	// online (10 s polling), which outlasts the startup burst; capturing the
	// timestamp afterwards would exclude all non-dropped monitoring log entries.
	startedAt := time.Now().UTC().Format(time.RFC3339)

>>>>>>> e6ad8b1 (Stop integration tests from changing each other's policy revisions (#18270))
	policy, agentID, err := tools.InstallAgentWithPolicy(ctx, t, installOpts, agentFixture, kibClient, createPolicyReq)
	require.NoError(t, err)

	t.Cleanup(func() {
		// Use a separate context as the one in the test body will have been cancelled at this point.
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()

		t.Log("Un-enrolling Elastic Agent...")
		assert.NoError(t, fleettools.UnEnrollAgent(cleanupCtx, info.KibanaClient, agentID))

		t.Log("Restoring hostname...")
		err := setHostname(cleanupCtx, origHostname, t.Log)
		require.NoError(t, err)

		t.Log("Restoring original /etc/hosts...")
		err = setEtcHosts(origEtcHosts)
		require.NoError(t, err)
	})

	t.Log("Verify that agent name is short hostname")
	agent := verifyAgentName(ctx, t, agentID, shortName, info.KibanaClient)

	t.Log("Verify that hostname in `logs-*` and `metrics-*` is short hostname")
	verifyHostNameInIndices(t, "logs-*", shortName, info.Namespace, info.ESClient)
	verifyHostNameInIndices(t, "metrics-*", shortName, info.Namespace, info.ESClient)

<<<<<<< HEAD
	t.Log("Update Agent policy to enable FQDN")
	policy.AgentFeatures = []map[string]interface{}{
		{
			"name":    "fqdn",
			"enabled": true,
=======
	// Use a map so iteration order is not guaranteed; each subtest is self-contained and must
	// pass regardless of the order the runtimes run in.
	runtimes := map[string]component.RuntimeManager{
		"process":      component.ProcessRuntimeManager,
		"beatreceiver": component.OtelRuntimeManager,
	}
	for name, runtime := range runtimes {
		t.Run(name, func(t *testing.T) {
			t.Logf("Update Agent policy to enable FQDN with monitoring runtime %q", runtime)
			updatePolicyReq := kibana.AgentPolicyUpdateRequest{
				Name:      policy.Name,
				Namespace: info.Namespace,
				AgentFeatures: []map[string]interface{}{
					{
						"name":    "fqdn",
						"enabled": true,
					},
				},
				Overrides: map[string]interface{}{
					"agent": map[string]interface{}{
						"monitoring": map[string]interface{}{
							"_runtime_experimental": string(runtime),
						},
					},
				},
			}
			updatedPolicy, err := kibClient.UpdatePolicy(ctx, policy.ID, updatePolicyReq)
			require.NoError(t, err)

			t.Log("Wait until policy has been applied by Agent")
			require.Eventually(
				t,
				tools.IsPolicyRevision(ctx, t, kibClient, agent.ID, updatedPolicy.Revision),
				2*time.Minute,
				1*time.Second,
			)

			t.Logf("Verify that the monitoring beats are running as %q", runtime)
			assertMonitoringRuntime(ctx, t, agentFixture, runtime)

			// Capture the timestamp only after the runtime switch has been applied, so the
			// document check below can't be satisfied by documents produced under the previous
			// runtime.
			since := time.Now().UTC().Format(time.RFC3339)

			t.Log("Verify that agent name is FQDN")
			verifyAgentName(ctx, t, agentID, fqdn, info.KibanaClient)

			t.Log("Verify that hostname in `logs-*` and `metrics-*` is FQDN")
			verifyHostNameInIndices(t, "logs-*", fqdn, since, info.Namespace, info.ESClient)
			verifyHostNameInIndices(t, "metrics-*", fqdn, since, info.Namespace, info.ESClient)
		})
	}

	t.Log("Update Agent policy to disable FQDN")
	updatePolicyReq := kibana.AgentPolicyUpdateRequest{
		Name:      policy.Name,
		Namespace: info.Namespace,
		AgentFeatures: []map[string]interface{}{
			{
				"name":    "fqdn",
				"enabled": false,
			},
>>>>>>> e6ad8b1 (Stop integration tests from changing each other's policy revisions (#18270))
		},
	}
	updatePolicyReq := kibana.AgentPolicyUpdateRequest{
		Name:          policy.Name,
		Namespace:     info.Namespace,
		AgentFeatures: policy.AgentFeatures,
	}
	updatedPolicy, err := kibClient.UpdatePolicy(ctx, policy.ID, updatePolicyReq)
	require.NoError(t, err)

	t.Log("Wait until policy has been applied by Agent")
	require.Eventually(
		t,
		tools.IsPolicyRevision(ctx, t, kibClient, agent.ID, updatedPolicy.Revision),
		2*time.Minute,
		1*time.Second,
	)

	t.Log("Verify that agent name is FQDN")
	verifyAgentName(ctx, t, agentID, fqdn, info.KibanaClient)

	t.Log("Verify that hostname in `logs-*` and `metrics-*` is FQDN")
	verifyHostNameInIndices(t, "logs-*", fqdn, info.Namespace, info.ESClient)
	verifyHostNameInIndices(t, "metrics-*", fqdn, info.Namespace, info.ESClient)

	t.Log("Update Agent policy to disable FQDN")
	policy.AgentFeatures = []map[string]interface{}{
		{
			"name":    "fqdn",
			"enabled": false,
		},
	}
	updatePolicyReq = kibana.AgentPolicyUpdateRequest{
		Name:          policy.Name,
		Namespace:     info.Namespace,
		AgentFeatures: policy.AgentFeatures,
	}
	updatedPolicy, err = kibClient.UpdatePolicy(ctx, policy.ID, updatePolicyReq)
	require.NoError(t, err)

	t.Log("Wait until policy has been applied by Agent")
	require.Eventually(
		t,
		tools.IsMinPolicyRevision(ctx, t, kibClient, agent.ID, updatedPolicy.Revision),
		2*time.Minute,
		1*time.Second,
	)

	t.Log("Verify that agent name is short hostname again")
	verifyAgentName(ctx, t, agentID, shortName, info.KibanaClient)

	// TODO: Re-enable assertion once https://github.com/elastic/elastic-agent/issues/3078 is
	// investigated for root cause and resolved.
	// t.Log("Verify that hostname in `logs-*` and `metrics-*` is short hostname again")
	// verifyHostNameInIndices(t, "logs-*", shortName, info.ESClient)
	// verifyHostNameInIndices(t, "metrics-*", shortName, info.ESClient)
}

func verifyAgentName(ctx context.Context, t *testing.T, agentID, hostname string, kibClient *kibana.Client) kibana.GetAgentResponse {
	t.Helper()

	var agent kibana.GetAgentResponse
	var err error

	require.Eventually(
		t,
		func() bool {
			agent, err = kibClient.GetAgent(ctx, kibana.GetAgentRequest{ID: agentID})
			return err == nil && agent.LocalMetadata.Host.Hostname == hostname
		},
		5*time.Minute,
		5*time.Second,
	)

	return agent
}

func verifyHostNameInIndices(t *testing.T, indices, hostname, namespace string, esClient *elasticsearch.Client) {
	queryRaw := map[string]interface{}{
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must": []map[string]interface{}{
					{
						"term": map[string]interface{}{
							"host.name": map[string]interface{}{
								"value": hostname,
							},
						},
					},
					{
						"term": map[string]interface{}{
							"data_stream.namespace": map[string]interface{}{
								"value": namespace,
							},
						},
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	err := json.NewEncoder(&buf).Encode(queryRaw)
	require.NoError(t, err)

	search := esClient.Search

	require.EventuallyWithT(
		t,
		func(collect *assert.CollectT) {
			resp, err := search(
				search.WithIndex(indices),
				search.WithSort("@timestamp:desc"),
				search.WithFilterPath("hits.hits"),
				search.WithSize(1),
				search.WithBody(&buf),
			)
			require.NoError(collect, err)
			require.False(collect, resp.IsError())
			defer resp.Body.Close()

			var body struct {
				Hits struct {
					Hits []struct {
						Source struct {
							Host struct {
								Name string `json:"name"`
							} `json:"host"`
						} `json:"_source"`
					} `json:"hits"`
				} `json:"hits"`
			}
			decoder := json.NewDecoder(resp.Body)
			err = decoder.Decode(&body)
			require.NoError(collect, err)

			assert.Len(collect, body.Hits.Hits, 1)
		},
		2*time.Minute,
		5*time.Second,
	)
}

func getHostname(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "hostname")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(string(out)), nil
}

func getEtcHosts() ([]byte, error) {
	filename := string(filepath.Separator) + filepath.Join("etc", "hosts")
	return os.ReadFile(filename)
}

func setHostFQDN(ctx context.Context, etcHosts []byte, externalIP, fqdn string, log func(args ...any)) error {
	filename := string(filepath.Separator) + filepath.Join("etc", "hosts")

	// Add entry for FQDN in /etc/hosts
	parts := strings.Split(fqdn, ".")
	shortName := parts[0]
	line := fmt.Sprintf("%s\t%s %s\n", externalIP, fqdn, shortName)

	etcHosts = append(etcHosts, []byte(line)...)
	err := os.WriteFile(filename, etcHosts, 0o644)
	if err != nil {
		return err
	}

	// Set hostname to FQDN
	cmd := exec.CommandContext(ctx, "hostname", shortName)
	output, err := cmd.Output()
	if err != nil {
		log(string(output))
	}

	return err
}

func setEtcHosts(data []byte) error {
	filename := string(filepath.Separator) + filepath.Join("etc", "hosts")
	return os.WriteFile(filename, data, 0o644)
}

func setHostname(ctx context.Context, hostname string, log func(args ...any)) error {
	cmd := exec.CommandContext(ctx, "hostname", hostname)
	output, err := cmd.Output()
	if err != nil {
		log(string(output))
	}
	return err
}

func getExternalIP() (string, error) {
	resp, err := http.Get("https://api.ipify.org")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(string(body)), nil
}
