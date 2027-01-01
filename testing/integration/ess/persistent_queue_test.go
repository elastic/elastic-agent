// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package ess

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	"github.com/kardianos/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/testing/estools"
	"github.com/elastic/elastic-agent/internal/pkg/agent/install"
	atesting "github.com/elastic/elastic-agent/pkg/testing"
	"github.com/elastic/elastic-agent/pkg/testing/define"
	"github.com/elastic/elastic-agent/testing/integration"
)

const persistentQueueConfigTemplate = `
agent.internal.runtime.filebeat.benchmark: otel
agent.monitoring.enabled: false
inputs:
  - type: benchmark
    id: benchmark-persistent-queue
    use_output: default
    streams:
      - id: persistent-queue
        data_stream:
          dataset: persistentqueue
          namespace: {{.Namespace}}
        message: {{.Message}}
        count: {{.Count}}
outputs:
  default:
    type: elasticsearch
    preset: balanced
    hosts: [{{.ESEndpoint}}]
    api_key: "{{.ESApiKey}}"
    queue:
      persistent:
        file_storage:
          max_size: 104857600
`

func TestPersistentQueueSurvivesRestart(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		Sudo:  true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	const numEvents = 10
	const beforeMsg = "before-restart"
	const afterMsg = "after-restart"

	var bulkHits atomic.Int64
	failingES := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "_bulk") {
			bulkHits.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingES.Close()

	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err)
	esApiKey, err := getDecodedApiKey(createESApiKey(t, info.ESClient))
	require.NoError(t, err)

	tmpl := template.Must(template.New("config").Parse(persistentQueueConfigTemplate))
	render := func(endpoint, message string) []byte {
		var buf bytes.Buffer
		require.NoError(t, tmpl.Execute(&buf, map[string]any{
			"Namespace":  info.Namespace,
			"Message":    message,
			"Count":      numEvents,
			"ESEndpoint": endpoint,
			"ESApiKey":   esApiKey,
		}))
		return buf.Bytes()
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)
	require.NoError(t, fixture.Prepare(ctx))
	require.NoError(t, fixture.Configure(ctx, render(failingES.URL, beforeMsg)))

	output, err := fixture.Install(ctx, &atesting.InstallOpts{Privileged: true, Force: true})
	require.NoError(t, err, "install failed: %s", output)

	require.Eventually(t, func() bool { return bulkHits.Load() > 0 },
		3*time.Minute, time.Second, "exporter never sent a bulk request to the failing endpoint")

	topPath := fixture.WorkDir()
	err = install.StopService(topPath, install.DefaultStopTimeout, install.DefaultStopInterval)
	if err != nil && runtime.GOOS == define.Windows && strings.Contains(err.Error(), "The service has not been started.") {
		err = nil
	}
	require.NoError(t, err, "error stopping agent service")
	require.Eventually(t, func() bool {
		status, err := install.StatusService(topPath)
		return err == nil && status != service.StatusRunning
	}, 5*time.Minute, 500*time.Millisecond, "service never stopped")

	queueDir := filepath.Join(topPath, "data", "exporter-queue", "default")
	entries, err := os.ReadDir(queueDir)
	require.NoError(t, err, "reading queue directory")
	assert.True(t, hasRegularFile(entries), "no queue db file in %s", queueDir)

	require.NoError(t, fixture.Configure(ctx, render(esEndpoint, afterMsg)))
	require.NoError(t, install.StartService(topPath), "error starting agent service")

	index := "logs-persistentqueue-" + info.Namespace
	query := map[string]any{"query": map[string]any{"match_all": map[string]any{}}}
	var docs estools.Documents
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		docs, err = estools.PerformQueryForRawQuery(ctx, query, index, info.ESClient)
		require.NoError(c, err)
		assert.Equal(c, 2*numEvents, docs.Hits.Total.Value)
	}, 5*time.Minute, 5*time.Second, "expected %d documents in %s", 2*numEvents, index)

	counts := map[string]int{}
	for _, hit := range docs.Hits.Hits {
		msg, _ := hit.Source["message"].(string)
		counts[msg]++
	}
	assert.Equal(t, numEvents, counts[beforeMsg], "events replayed from the persistent queue")
	assert.Equal(t, numEvents, counts[afterMsg], "events generated after the restart")
}

func hasRegularFile(entries []os.DirEntry) bool {
	for _, e := range entries {
		if e.Type().IsRegular() {
			return true
		}
	}
	return false
}
