// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.
//go:build integration

package ess

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/gofrs/uuid/v5"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/testcontainers/testcontainers-go"

	"github.com/elastic/beats/v7/pkg/mapstr"
	"github.com/elastic/beats/v7/pkg/testing/estools"
	"github.com/elastic/beats/v7/pkg/transport/tlscommontest"
	"github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/control/v2/cproto"
	aTesting "github.com/elastic/elastic-agent/pkg/testing"
	"github.com/elastic/elastic-agent/pkg/testing/define"
	"github.com/elastic/elastic-agent/pkg/testing/tools/testcontext"
	"github.com/elastic/elastic-agent/testing/integration"
	"github.com/elastic/go-elasticsearch/v9"
	mockes "github.com/elastic/mock-es/pkg/api"
	"github.com/elastic/sarama"
)

const apmProcessingContent = `2023-06-19 05:20:50 ERROR This is a test error message
2023-06-20 12:50:00 DEBUG This is a test debug message 2
2023-06-20 12:51:00 DEBUG This is a test debug message 3
2023-06-20 12:52:00 DEBUG This is a test debug message 4`

const apmOtelConfig = `receivers:
  filelog:
    include: [ %s ]
    start_at: beginning  # read apm logs even if otel starts after they are written
    operators:
      - type: regex_parser
        regex: '^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<sev>[A-Z]*) (?P<msg>.*)$'
        timestamp:
          parse_from: attributes.time
          layout: '%%Y-%%m-%%d %%H:%%M:%%S'
        severity:
          parse_from: attributes.sev

processors:
  resource:
    attributes:
    # APM Server will use service.name for data stream name: logs-apm.app.<service_name>-default
    - key: service.name
      action: insert
      value: elastic-otel-test
    - key: host.test-id
      action: insert
      value: %s

exporters:
  debug:
    verbosity: detailed
    sampling_initial: 10000
    sampling_thereafter: 10000
  otlp/elastic:
      endpoint: "127.0.0.1:8200"
      tls:
        insecure: true

service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [filelog]
      processors: [resource]
      exporters:
        - debug
        - otlp/elastic`

func TestOtelStartShutdown(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
	})

	otelConfig := `receivers:
  nop:
exporters:
  nop:
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers:
        - nop
      exporters:
        - nop
`
	output := &bytes.Buffer{}
	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version(), aTesting.WithCmdOutput(output))
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	err = fixture.ConfigureOtel(t.Context(), []byte(otelConfig))
	require.NoError(t, err)

	wg := sync.WaitGroup{}
	wg.Add(1)
	t.Cleanup(wg.Wait)
	go func() {
		defer wg.Done()
		assert.NoError(t, fixture.RunOtelWithClient(ctx))
	}()

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Otel Collector output:")
			t.Log(output.String())
		}
	})

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Contains(collect, output.String(), "Everything is ready")
	}, time.Second*30, time.Second)

	// stop the collector and check that it emitted logs indicating a graceful shutdown
	fixture.Stop()
	wg.Wait()

	// Poll briefly: process.Info.Wait (used by RunOtelWithClient) returns as
	// soon as the agent process exits and does not synchronize with the
	// exec.Cmd stdio goroutines, so the last few log lines may still be in
	// the kernel pipe buffer when wg.Wait returns.
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Contains(collect, output.String(), "Shutdown complete")
	}, 5*time.Second, 100*time.Millisecond)
}

func TestOtelFileProcessing(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
	})

	// replace default elastic-agent.yml with otel config
	// otel mode should be detected automatically
	tmpDir := t.TempDir()
	// create input file
	numEvents := 50
	inputFilePath := filepath.Join(tmpDir, "input.txt")
	var inputContent bytes.Buffer
	for i := 0; i < numEvents; i++ {
		fmt.Fprintf(&inputContent, "Line %d\n", i)
	}
	err := os.WriteFile(inputFilePath, inputContent.Bytes(), 0o600)
	require.NoError(t, err, "failed to write data to temp file")
	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(inputFilePath)
			if err != nil {
				t.Logf("no data file to import at %s", inputFilePath)
				return
			}
			t.Logf("contents of import file:\n%s\n", string(contents))
		}
	})
	// create output filename
	outputFilePath := filepath.Join(tmpDir, "output.txt")
	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(outputFilePath)
			if err != nil {
				t.Logf("no output data at %s", inputFilePath)
				return
			}
			t.Logf("contents of output file:\n%s\n", string(contents))
		}
	})
	// create the otel config with input and output
	type otelConfigOptions struct {
		InputPath  string
		OutputPath string
	}
	otelConfigTemplate := `receivers:
  filelog:
    include:
      - {{.InputPath}}
    start_at: beginning

exporters:
  file:
    path: {{.OutputPath}}
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers:
        - filelog
      exporters:
        - file
`
	otelConfigPath := filepath.Join(tmpDir, "otel.yml")
	var otelConfigBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("otelConfig").Parse(otelConfigTemplate)).Execute(&otelConfigBuffer,
			otelConfigOptions{
				InputPath:  inputFilePath,
				OutputPath: outputFilePath,
			}))
	require.NoError(t, os.WriteFile(otelConfigPath, otelConfigBuffer.Bytes(), 0o600))
	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(otelConfigPath)
			if err != nil {
				t.Logf("No otel configuration file at %s", otelConfigPath)
				return
			}
			t.Logf("Contents of otel config file:\n%s\n", string(contents))
		}
	})
	// now we can actually run the test

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version(), aTesting.WithAdditionalArgs([]string{"--config", otelConfigPath}))
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx, fakeComponent)
	require.NoError(t, err)

	// remove elastic-agent.yml, otel should be independent
	require.NoError(t, os.Remove(filepath.Join(fixture.WorkDir(), "elastic-agent.yml")))

	var fixtureWg sync.WaitGroup
	fixtureWg.Add(1)
	go func() {
		defer fixtureWg.Done()
		err = fixture.RunOtelWithClient(ctx)
	}()

	validateCommandIsWorking(t, ctx, fixture, tmpDir)

	var content []byte
	require.Eventually(t,
		func() bool {
			// verify file exists
			content, err = os.ReadFile(outputFilePath)
			if err != nil || len(content) == 0 {
				return false
			}

			found := bytes.Count(content, []byte(filepath.Base(inputFilePath)))
			return found == numEvents
		},
		3*time.Minute, 500*time.Millisecond,
		"there should be exported logs by now")
	cancel()
	fixtureWg.Wait()
	require.True(t, err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded), "Retrieved unexpected error: %s", err.Error())
}

func TestOtelHybridFileProcessing(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			// input path missing on windows
			{Type: define.Linux},
			{Type: define.Darwin},
		},
	})

	// otel mode should be detected automatically
	tmpDir := t.TempDir()
	// create input file
	numEvents := 50
	inputFilePath := filepath.Join(tmpDir, "input.txt")
	var inputContent bytes.Buffer
	for i := 0; i < numEvents; i++ {
		fmt.Fprintf(&inputContent, "Line %d\n", i)
	}
	err := os.WriteFile(inputFilePath, inputContent.Bytes(), 0o600)
	require.NoError(t, err, "failed to write data to temp file")
	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(inputFilePath)
			if err != nil {
				t.Logf("no data file to import at %s", inputFilePath)
				return
			}
			t.Logf("contents of import file:\n%s\n", string(contents))
		}
	})
	// create output filename
	outputFilePath := filepath.Join(tmpDir, "output.txt")
	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(outputFilePath)
			if err != nil {
				t.Logf("no output data at %s", inputFilePath)
				return
			}
			t.Logf("contents of output file:\n%s\n", string(contents))
		}
	})
	// create the otel config with input and output
	type otelConfigOptions struct {
		InputPath  string
		OutputPath string
	}
	otelConfigTemplate := `receivers:
  filelog:
    include:
      - {{.InputPath}}
    start_at: beginning

exporters:
  file:
    path: {{.OutputPath}}
service:
  pipelines:
    logs:
      receivers:
        - filelog
      exporters:
        - file
  telemetry:
    metrics:
      level: none
`
	var otelConfigBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("otelConfig").Parse(otelConfigTemplate)).Execute(&otelConfigBuffer,
			otelConfigOptions{
				InputPath:  inputFilePath,
				OutputPath: outputFilePath,
			}))

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx, fakeComponent)
	require.NoError(t, err)

	var fixtureWg sync.WaitGroup
	fixtureWg.Add(1)
	go func() {
		defer fixtureWg.Done()
		err = fixture.Run(ctx, aTesting.State{
			Configure: otelConfigBuffer.String(),
			Reached: func(state *client.AgentState) bool {
				// keep running (context cancel will stop it)
				return false
			},
		})
	}()

	var content []byte
	require.Eventually(t,
		func() bool {
			// verify file exists
			content, err = os.ReadFile(outputFilePath)
			if err != nil || len(content) == 0 {
				return false
			}

			found := bytes.Count(content, []byte(filepath.Base(inputFilePath)))
			return found == numEvents
		},
		3*time.Minute, 500*time.Millisecond,
		"there should be exported logs by now")

	statusCtx, statusCancel := context.WithTimeout(ctx, 5*time.Second)
	defer statusCancel()

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		status, statusErr := fixture.ExecStatus(statusCtx)
		assert.NoError(collect, statusErr)
		// agent should be healthy
		assert.Equal(collect, int(cproto.State_HEALTHY), status.State)
		// we should have no normal components running
		assert.Zero(collect, len(status.Components))

		// we should have filebeatreceiver and metricbeatreceiver running
		otelCollectorStatus := status.Collector
		require.NotNil(collect, otelCollectorStatus)
		assert.Equal(collect, int(cproto.CollectorComponentStatus_StatusOK), otelCollectorStatus.Status)
	}, 1*time.Minute, 1*time.Second)

	cancel()
	fixtureWg.Wait()
}

func validateCommandIsWorking(t *testing.T, ctx context.Context, fixture *aTesting.Fixture, tempDir string) {
	fileProcessingConfig := []byte(`receivers:
  filelog:
    include: [ "/var/log/system.log", "/var/log/syslog"  ]
    start_at: beginning

exporters:
  file:
    path: /tmp/testfileprocessing.json
service:
  pipelines:
    logs:
      receivers: [filelog]
      exporters:
        - file
`)
	cfgFilePath := filepath.Join(tempDir, "otel-valid.yml")
	require.NoError(t, os.WriteFile(cfgFilePath, fileProcessingConfig, 0o600))

	// check `elastic-agent otel validate` command works for otel config
	cmd, err := fixture.PrepareAgentCommand(ctx, []string{"otel", "validate", "--config", cfgFilePath})
	require.NoError(t, err)

	err = cmd.Run()
	require.NoError(t, err)

	// check feature gate works
	out, err := fixture.Exec(ctx, []string{"otel", "validate", "--config", cfgFilePath, "--feature-gates", "foo.bar"})
	require.Error(t, err)
	require.Contains(t, string(out), `no such feature gate "foo.bar"`)

	// check `elastic-agent otel validate` command works for invalid otel config
	cfgFilePath = filepath.Join(tempDir, "otel-invalid.yml")
	fileInvalidOtelConfig := []byte(`receivers:
  filelog:
    include: [ "/var/log/system.log", "/var/log/syslog"  ]
    start_at: beginning

exporters:
  file:
    path: /tmp/testfileprocessing.json
service:
  pipelines:
    logs:
      receivers: [filelog]
      processors: [nonexistingprocessor]
      exporters:
        - file
`)
	require.NoError(t, os.WriteFile(cfgFilePath, fileInvalidOtelConfig, 0o600))

	out, err = fixture.Exec(ctx, []string{"otel", "validate", "--config", cfgFilePath})
	require.Error(t, err)
	require.False(t, len(out) == 0)
	require.Contains(t, string(out), `service::pipelines::logs: references processor "nonexistingprocessor" which is not configured`)
}

var logsIngestionConfigTemplate = `
exporters:
  debug:
    verbosity: basic

  elasticsearch:
    api_key: {{.ESApiKey}}
    endpoint: {{.ESEndpoint}}
    logs_index: {{.TestId}}
    sending_queue:
      wait_for_result: true
      block_on_overflow: true
      enabled: true
      batch:
        min_size: 2000
        max_size: 10000
        flush_timeout: 1s

processors:
  resource/add-test-id:
    attributes:
    - key: test.id
      action: insert
      value: {{.TestId}}

  transform/add-mapping-mode:
    log_statements:
    - context: scope
      statements:
      - set(attributes["elastic.mapping.mode"], "none")

receivers:
  filelog:
    include:
      - {{.InputFilePath}}
    start_at: beginning

service:
  pipelines:
    logs:
      exporters:
        - debug
        - elasticsearch
      processors:
        - resource/add-test-id
        - transform/add-mapping-mode
      receivers:
        - filelog
  telemetry:
    metrics:
      level: none
    logs:
      level: DEBUG
      encoding: json
      disable_stacktrace: true
      output_paths:
        - {{.OTelLogFile}}
`

func TestOtelLogsIngestion(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	// Prepare the OTel config.
	testId := info.Namespace

	// Ensure everything is saved in case of test failure
	// this folder is also collected on CI.
	tempDir := aTesting.TempDir(t, "..", "..", "..", "build")
	inputFilePath := filepath.Join(tempDir, "input.log")
	otelLogFilePath := filepath.Join(tempDir, "elastic-agent.ndjson")

	esHost, err := integration.GetESHost()
	require.NoError(t, err, "failed to get ES host")
	require.True(t, len(esHost) > 0)

	esClient := info.ESClient
	require.NotNil(t, esClient)
	esApiKey := createESApiKey(t, esClient)

	logsIngestionConfig := logsIngestionConfigTemplate
	logsIngestionConfig = strings.ReplaceAll(logsIngestionConfig, "{{.ESApiKey}}", esApiKey.Encoded)
	logsIngestionConfig = strings.ReplaceAll(logsIngestionConfig, "{{.ESEndpoint}}", esHost)
	logsIngestionConfig = strings.ReplaceAll(logsIngestionConfig, "{{.InputFilePath}}", inputFilePath)
	logsIngestionConfig = strings.ReplaceAll(logsIngestionConfig, "{{.TestId}}", testId)
	logsIngestionConfig = strings.ReplaceAll(logsIngestionConfig, "{{.OTelLogFile}}", otelLogFilePath)

	cfgFilePath := filepath.Join(tempDir, "otel.yml")
	require.NoError(t, os.WriteFile(cfgFilePath, []byte(logsIngestionConfig), 0o600))

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version(), aTesting.WithAdditionalArgs([]string{"--config", cfgFilePath}))
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx, fakeComponent)
	require.NoError(t, err)

	// remove elastic-agent.yml, otel should be independent
	require.NoError(t, os.Remove(filepath.Join(fixture.WorkDir(), "elastic-agent.yml")))

	// validate that the configuration is valid
	validateCommandIsWorking(t, ctx, fixture, tempDir)

	// start the collector
	var fixtureWg sync.WaitGroup
	fixtureWg.Add(1)
	go func() {
		defer fixtureWg.Done()
		err = fixture.RunOtelWithClient(ctx)
	}()

	// Write logs to input file.
	logsCount := 10_000
	inputFile, err := os.OpenFile(inputFilePath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	for i := 0; i < logsCount; i++ {
		_, err = fmt.Fprintf(inputFile, "This is a test log message %d\n", i+1)
		require.NoError(t, err)
	}
	inputFile.Close()

	// It takes about 45s to ingest all files on local tests,
	// so set the timeout to 5min to be on the safe side.
	require.EventuallyWithT(
		t,
		func(c *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			docs, err := estools.GetAllLogsForIndexWithContext(
				findCtx,
				esClient,
				testId)
			require.NoError(c, err)
			require.Equalf(
				c,
				logsCount,
				docs.Hits.Total.Value,
				"expecting %d events",
				logsCount)
		},
		5*time.Minute,
		time.Second,
		"did not find the expected number of events")

	cancel()
	fixtureWg.Wait()
	require.True(t, err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded), "Retrieved unexpected error: %s", err.Error())
}

func TestOtelAPMIngestion(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Stack: &define.Stack{},
		Local: true,
		OS: []define.OS{
			// apm server not supported on darwin
			{Type: define.Linux},
		},
	})

	const apmVersionMismatch = "The APM integration must be upgraded"
	const apmReadyLog = "all precondition checks are now satisfied"
	logWatcher := aTesting.NewLogWatcher(t,
		apmVersionMismatch, // apm version mismatch
		apmReadyLog,        // apm ready
	)

	// prepare agent
	testId := info.Namespace
	tempDir := t.TempDir()
	cfgFilePath := filepath.Join(tempDir, "otel.yml")
	fileName := "content.log"
	apmConfig := fmt.Sprintf(apmOtelConfig, filepath.Join(tempDir, fileName), testId)
	require.NoError(t, os.WriteFile(cfgFilePath, []byte(apmConfig), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(tempDir, fileName), []byte{}, 0o600))

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version(), aTesting.WithAdditionalArgs([]string{"--config", cfgFilePath}))
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx, fakeComponent)
	require.NoError(t, err)

	// prepare input
	agentWorkDir := fixture.WorkDir()

	err = fixture.EnsurePrepared(ctx)
	require.NoError(t, err)

	componentsDir, err := aTesting.FindComponentsDir(agentWorkDir, "")
	require.NoError(t, err)

	// start apm default config just configure ES output
	esHost, err := integration.GetESHost()
	require.NoError(t, err, "failed to get ES host")
	require.True(t, len(esHost) > 0)

	esClient := info.ESClient
	esApiKey := createESApiKey(t, esClient)

	apmArgs := []string{
		"run",
		"-e",
		"-E", "output.elasticsearch.hosts=['" + esHost + "']",
		"-E", "output.elasticsearch.api_key=" + fmt.Sprintf("%s:%s", esApiKey.ID, esApiKey.APIKey),
		"-E", "apm-server.host=127.0.0.1:8200",
		"-E", "apm-server.ssl.enabled=false",
	}

	apmPath := filepath.Join(componentsDir, "apm-server")
	var apmFixtureWg sync.WaitGroup
	apmFixtureWg.Add(1)
	apmContext, apmCancel := context.WithCancel(ctx)
	defer apmCancel()
	var apmRunErr error
	go func() {
		apmRunErr = aTesting.RunProcess(t,
			logWatcher,
			apmContext, 0,
			true, true,
			apmPath, apmArgs...)
		apmFixtureWg.Done()
	}()

	// start agent
	var fixtureWg sync.WaitGroup
	fixtureWg.Add(1)
	var otelRunErr error
	go func() {
		otelRunErr = fixture.RunOtelWithClient(ctx)
		fixtureWg.Done()
	}()

	// wait for apm to start
	err = logWatcher.WaitForKeys(ctx,
		10*time.Minute,
		500*time.Millisecond,
		apmReadyLog,
	)
	require.NoError(t, err, "APM not initialized")

	require.NoError(t, os.WriteFile(filepath.Join(tempDir, fileName), []byte(apmProcessingContent), 0o600))

	// check index
	var hits int
	match := map[string]interface{}{
		"labels.host_test-id": testId,
	}

	// apm mismatch or proper docs in ES

	watchLines := linesTrackMap([]string{
		"This is a test error message",
		"This is a test debug message 2",
		"This is a test debug message 3",
		"This is a test debug message 4",
	})

	// failed to get APM version mismatch in time
	// processing should be running
	var apmVersionMismatchEncountered bool
	require.Eventually(t,
		func() bool {
			if logWatcher.KeyOccured(apmVersionMismatch) {
				// mark skipped to make it explicit it was not successfully evaluated
				apmVersionMismatchEncountered = true
				return true
			}

			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()
			docs, err := estools.GetLogsForIndexWithContext(findCtx, esClient, "logs-apm*", match)
			if err != nil {
				return false
			}

			hits = len(docs.Hits.Hits)
			if hits <= 0 {
				return false
			}

			for _, hit := range docs.Hits.Hits {
				s, found := hit.Source["message"]
				if !found {
					continue
				}

				for k := range watchLines {
					if strings.Contains(fmt.Sprint(s), k) {
						watchLines[k] = true
					}
				}
			}
			return mapAllTrue(watchLines)
		},
		5*time.Minute, 500*time.Millisecond,
		fmt.Sprintf("there should be apm logs by now: %#v", watchLines))

	if apmVersionMismatchEncountered {
		t.Skip("agent version needs to be equal to stack version")
	}

	// cleanup apm
	cancel()
	apmCancel()
	fixtureWg.Wait()
	apmFixtureWg.Wait()
	require.True(t, otelRunErr == nil || errors.Is(otelRunErr, context.Canceled) || errors.Is(otelRunErr, context.DeadlineExceeded), "unexpected otel runner error: %s", otelRunErr)
	require.True(t, apmRunErr == nil || errors.Is(apmRunErr, context.Canceled) || errors.Is(apmRunErr, context.DeadlineExceeded), "unexpected apm runner error: %s", apmRunErr)
}

func createESApiKey(t *testing.T, esClient *elasticsearch.Client) estools.APIKeyResponse {
	esApiKey, err := estools.CreateAPIKey(
		t.Context(),
		esClient,
		estools.APIKeyRequest{Name: "test-api-key", Expiration: "1d"},
	)

	require.NoError(t, err, "error creating API key")
	require.Truef(
		t,
		len(esApiKey.APIKey) > 1 && len(esApiKey.Encoded) > 1,
		"api key is invalid %q",
		esApiKey)

	return esApiKey
}

// getDecodedApiKey returns a decoded API key appropriate for use in beats configurations.
func getDecodedApiKey(keyResponse estools.APIKeyResponse) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(keyResponse.Encoded)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func linesTrackMap(lines []string) map[string]bool {
	mm := make(map[string]bool)
	for _, l := range lines {
		mm[l] = false
	}
	return mm
}

func mapAllTrue(mm map[string]bool) bool {
	for _, v := range mm {
		if !v {
			return false
		}
	}

	return true
}

func TestOtelFilestreamInput(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})
	tmpDir := t.TempDir()
	numEvents := 50
	// Create the data file to ingest
	inputFilePath := filepath.Join(tmpDir, "input.txt")
	var inputContent bytes.Buffer
	for i := 0; i < numEvents; i++ {
		fmt.Fprintf(&inputContent, "Line %d\n", i)
	}
	err := os.WriteFile(inputFilePath, inputContent.Bytes(), 0o600)
	require.NoError(t, err, "failed to write data to temp file")
	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(inputFilePath)
			if err != nil {
				t.Logf("no data file to import at %s", inputFilePath)
				return
			}
			t.Logf("contents of import file:\n%s\n", string(contents))
		}
	})

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	// Create the otel configuration file
	type otelConfigOptions struct {
		InputPath  string
		ESEndpoint string
		ESApiKey   string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)
	decodedApiKey, err := getDecodedApiKey(esApiKey)
	require.NoError(t, err)
	configTemplate := `
inputs:
  - type: filestream
    id: filestream-e2e
    use_output: default
    streams:
      - id: e2e
        data_stream:
          dataset: e2e
        paths:
          - {{.InputPath}}
        prospector.scanner.fingerprint.enabled: false
        file_identity.native: ~
outputs:
  default:
    type: elasticsearch
    hosts: [{{.ESEndpoint}}]
    api_key: "{{.ESApiKey}}"
    preset: latency
    ssl.enabled: true
    ssl.verification_mode: full
  monitoring:
    type: elasticsearch
    hosts: [{{.ESEndpoint}}]
    api_key: "{{.ESApiKey}}"
    preset: latency
agent:
  monitoring:
    metrics: true
    logs: false
    use_output: monitoring
agent.internal.runtime.filebeat.filestream: otel
`
	index := ".ds-logs-e2e-*"
	var configBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			otelConfigOptions{
				InputPath:  inputFilePath,
				ESEndpoint: esEndpoint,
				ESApiKey:   decodedApiKey,
			}))

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output

	err = cmd.Start()
	require.NoError(t, err)

	// Make sure the Elastic-Agent process is not running before
	// exiting the test
	t.Cleanup(func() {
		// Ignore the error because we cancelled the context,
		// and that always returns an error
		_ = cmd.Wait()
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	// Make sure find the logs
	actualHits := &struct{ Hits int }{}
	assert.EventuallyWithT(t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			docs, err := estools.GetLogsForIndexWithContext(findCtx, info.ESClient, index, map[string]interface{}{
				"log.file.path": inputFilePath,
			})
			require.NoError(ct, err)

			actualHits.Hits = docs.Hits.Total.Value
			output, execErr := fixture.ExecStatus(ctx)
			require.NoError(ct, execErr)
			t.Logf("status output: %v", output)
			assert.Equal(ct, numEvents, actualHits.Hits)
		},
		2*time.Minute, 5*time.Second,
		"Expected %d logs, got %v", numEvents, actualHits)

	metricsIndex := ".ds-metrics-elastic_agent*"
	// Check metrics from self-monitoring
	assert.EventuallyWithT(t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			docs, err := estools.GetLogsForIndexWithContext(findCtx, info.ESClient, metricsIndex, map[string]interface{}{
				"component.id": "filestream-default",
			})
			require.NoError(ct, err)

			actualHits.Hits = docs.Hits.Total.Value
			output, execErr := fixture.ExecStatus(ctx)
			require.NoError(ct, execErr)
			t.Logf("status output: %v", output)
			assert.Greater(ct, actualHits.Hits, 0)
		},
		2*time.Minute, 5*time.Second,
		"Expected %d metrics events, got %v", numEvents, actualHits)

	cancel()
}

func TestOTelElasticsearchRetryStatusLevels(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
	})

	const (
		initialBackoff = time.Second
		maxBackoff     = 4 * time.Second
	)

	var (
		mu                       sync.Mutex
		bulkRequestTimes         []time.Time
		rejectedDocumentAttempts int
		successfulDocuments      []string
	)

	mockESHandler := mockes.NewDeterministicAPIHandler(
		uuid.Must(uuid.NewV4()),
		"",
		nil,
		time.Now().Add(time.Hour),
		0,
		0,
		func(action mockes.Action, event []byte) int {
			if action.Action != "create" {
				return http.StatusOK
			}

			message := string(event)
			mu.Lock()
			defer mu.Unlock()

			if strings.Contains(message, "Line 0") {
				rejectedDocumentAttempts++
				return http.StatusUnauthorized
			}

			successfulDocuments = append(successfulDocuments, message)
			return http.StatusOK
		},
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/_bulk" {
			mu.Lock()
			bulkRequestTimes = append(bulkRequestTimes, time.Now())
			attempts := len(bulkRequestTimes)
			mu.Unlock()

			if attempts <= 2 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}

		mockESHandler.ServeHTTP(w, r)
	})

	mockESServer := httptest.NewServer(mux)
	t.Cleanup(mockESServer.Close)

	inputPath := filepath.Join(t.TempDir(), "input.log")
	require.NoError(t, os.WriteFile(inputPath, []byte("Line 0\nLine 1\nLine 2\n"), 0o600))

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	configTemplate := `
inputs:
  - type: filestream
    id: retry-status-levels
    use_output: default
    streams:
      - id: retry-status-levels
        data_stream:
          dataset: retry_status_levels
        paths:
          - {{.InputPath}}
    queue.mem.flush.timeout: 0s
outputs:
  default:
    type: elasticsearch
    hosts: [{{.ESEndpoint}}]
    username: elastic
    password: changeme
    bulk_max_size: 3
    backoff:
      init: {{.InitialBackoff}}
      max: {{.MaxBackoff}}
agent:
  monitoring:
    metrics: false
    logs: false
  grpc.port: 4321
  internal:
    runtime.filebeat.filestream: otel
`

	var configBuffer bytes.Buffer
	require.NoError(t, template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer, map[string]any{
		"InputPath":      inputPath,
		"ESEndpoint":     mockESServer.URL,
		"InitialBackoff": initialBackoff,
		"MaxBackoff":     maxBackoff,
	}))

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(2*time.Minute))
	defer cancel()

	require.NoError(t, fixture.Prepare(ctx))
	require.NoError(t, fixture.Configure(ctx, configBuffer.Bytes()))

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output
	require.NoError(t, cmd.Start())

	t.Cleanup(func() {
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("Elastic-Agent output:\n%s", output.String())
		}
	})

	var requestTimes []time.Time
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()

		if len(bulkRequestTimes) != 3 || rejectedDocumentAttempts != 1 || len(successfulDocuments) != 2 {
			return false
		}
		requestTimes = append([]time.Time(nil), bulkRequestTimes...)
		return true
	}, 30*time.Second, 50*time.Millisecond, "expected two request retries and one terminal document-level 401")

	firstRetryDelay := requestTimes[1].Sub(requestTimes[0])
	secondRetryDelay := requestTimes[2].Sub(requestTimes[1])
	const schedulingTolerance = 250 * time.Millisecond

	assert.GreaterOrEqual(t, firstRetryDelay, initialBackoff/2-schedulingTolerance)
	assert.LessOrEqual(t, firstRetryDelay, initialBackoff+schedulingTolerance)
	assert.GreaterOrEqual(t, secondRetryDelay, initialBackoff-schedulingTolerance)
	assert.LessOrEqual(t, secondRetryDelay, 2*initialBackoff+schedulingTolerance)
	assert.GreaterOrEqual(t, secondRetryDelay, firstRetryDelay)

	assert.Never(t, func() bool {
		mu.Lock()
		defer mu.Unlock()

		return len(bulkRequestTimes) != 3 || rejectedDocumentAttempts != 1 || len(successfulDocuments) != 2
	}, 2*initialBackoff, 50*time.Millisecond, "document-level 401 should not be retried")
}

// TestOTelElasticsearchInvalidAPIKeyBackoff verifies that a standalone Agent
// retries request-level authentication failures with exponential backoff.
func TestOTelElasticsearchInvalidAPIKeyBackoff(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
	})

	const (
		initialBackoff = time.Second
		maxBackoff     = 4 * time.Second
		invalidAPIKey  = "invalid-api-key"
	)
	expectedEncodedAPIKey := base64.StdEncoding.EncodeToString([]byte(invalidAPIKey))

	var (
		mu                sync.Mutex
		bulkRequestTimes  []time.Time
		invalidKeyWasSent bool
	)

	mockESHandler := mockes.NewDeterministicAPIHandler(
		uuid.Must(uuid.NewV4()),
		"",
		nil,
		time.Now().Add(time.Hour),
		0,
		0,
		func(mockes.Action, []byte) int {
			return http.StatusOK
		},
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/_bulk" {
			mu.Lock()
			bulkRequestTimes = append(bulkRequestTimes, time.Now())
			authScheme, apiKey, found := strings.Cut(r.Header.Get("Authorization"), " ")
			// Verify the case-insensitive auth scheme and the exact base64-encoded API key.
			invalidKeyWasSent = invalidKeyWasSent || (found && strings.EqualFold(authScheme, "APIKey") && apiKey == expectedEncodedAPIKey)
			mu.Unlock()

			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		mockESHandler.ServeHTTP(w, r)
	})

	mockESServer := httptest.NewServer(mux)
	t.Cleanup(mockESServer.Close)

	inputPath := filepath.Join(t.TempDir(), "input.log")

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	configTemplate := `
inputs:
  - type: filestream
    id: invalid-api-key-backoff
    use_output: default
    streams:
      - id: invalid-api-key-backoff
        data_stream:
          dataset: invalid_api_key_backoff
        paths:
          - {{.InputPath}}
    queue.mem.flush.timeout: 0s
outputs:
  default:
    type: elasticsearch
    hosts: ["{{.ESEndpoint}}"]
    api_key: "{{.APIKey}}"
    bulk_max_size: 1
    backoff:
      init: {{.InitialBackoff}}
      max: {{.MaxBackoff}}
agent:
  monitoring:
    metrics: false
    logs: false
  grpc.port: 0
  internal:
    runtime.filebeat.filestream: otel
`
	var configBuffer bytes.Buffer
	require.NoError(t, template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer, map[string]any{
		"InputPath":      inputPath,
		"ESEndpoint":     mockESServer.URL,
		"APIKey":         invalidAPIKey,
		"InitialBackoff": initialBackoff,
		"MaxBackoff":     maxBackoff,
	}))

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(2*time.Minute))
	defer cancel()

	require.NoError(t, fixture.Prepare(ctx))
	require.NoError(t, fixture.Configure(ctx, configBuffer.Bytes()))

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output
	require.NoError(t, cmd.Start())

	t.Cleanup(func() {
		_ = cmd.Wait()
	})

	integration.GenerateLogFile(t, inputPath, 100*time.Millisecond, 1)

	var requestTimes []time.Time
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()

		if len(bulkRequestTimes) < 4 {
			return false
		}
		requestTimes = append([]time.Time(nil), bulkRequestTimes[:4]...)
		return true
	}, 30*time.Second, 50*time.Millisecond, "expected a retried request with an invalid API key")

	mu.Lock()
	keyWasSent := invalidKeyWasSent
	mu.Unlock()
	require.True(t, keyWasSent, "expected the configured invalid API key to be sent to Elasticsearch")

	firstRetryDelay := requestTimes[1].Sub(requestTimes[0])
	secondRetryDelay := requestTimes[2].Sub(requestTimes[1])
	thirdRetryDelay := requestTimes[3].Sub(requestTimes[2])
	const schedulingTolerance = 250 * time.Millisecond

	// First retry: 0.5 * initialBackoff
	assert.GreaterOrEqual(t, firstRetryDelay, initialBackoff/2-schedulingTolerance)
	assert.LessOrEqual(t, firstRetryDelay, initialBackoff+schedulingTolerance)

	// Second retry: initialBackoff
	assert.GreaterOrEqual(t, secondRetryDelay, initialBackoff-schedulingTolerance)
	assert.LessOrEqual(t, secondRetryDelay, 2*initialBackoff+schedulingTolerance)

	// Third retry: 2*initialBackoff
	assert.GreaterOrEqual(t, thirdRetryDelay, 2*initialBackoff-schedulingTolerance)
	assert.LessOrEqual(t, thirdRetryDelay, maxBackoff+schedulingTolerance)
}

func TestOTelHTTPMetricsInput(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	// Create the otel configuration file
	type otelConfigOptions struct {
		InputPath  string
		ESEndpoint string
		ESApiKey   string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)
	decodedApiKey, err := getDecodedApiKey(esApiKey)
	require.NoError(t, err)
	configTemplate := `
inputs:
  - type: http/metrics
    id: http-metrics-test
    use_output: default
    streams:
    - metricsets:
       - json
      path: "/stats"
      hosts:
        - http://localhost:6790
      period: 5s
      data_stream:
        dataset: e2e
      namespace: "json_namespace"
outputs:
  default:
    type: elasticsearch
    hosts: [{{.ESEndpoint}}]
    api_key: "{{.ESApiKey}}"
    preset: latency
agent.monitoring:
  metrics: false
  logs: false
  http:
    enabled: true
    port: 6790
`
	index := ".ds-metrics-e2e-*"
	var configBuffer bytes.Buffer

	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			otelConfigOptions{
				ESEndpoint: esEndpoint,
				ESApiKey:   decodedApiKey,
			}))

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output

	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 30*time.Second, 1*time.Second)

	// Make sure find the logs
	actualHits := &struct{ Hits int }{}
	assert.Eventually(t,
		func() bool {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			query := map[string]interface{}{
				"query": map[string]interface{}{
					"exists": map[string]interface{}{
						"field": "http.json_namespace.beat.cpu.system.ticks",
					},
				},
			}

			docs, err := estools.PerformQueryForRawQuery(findCtx, query, index, info.ESClient)
			require.NoError(t, err)

			actualHits.Hits = docs.Hits.Total.Value
			actualHits.Hits = docs.Hits.Total.Value
			return actualHits.Hits >= 1
		},
		2*time.Minute, 5*time.Second,
		"Expected at least %d logs, got %v", 1, actualHits.Hits)

	cancel()
	_ = cmd.Wait()
}

func TestHybridAgentE2E(t *testing.T) {
	// This test is a hybrid agent test that ingests a single log with
	// filebeat and fbreceiver. It then compares the final documents in
	// Elasticsearch to ensure they have no meaningful differences.
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})
	tmpDir := t.TempDir()
	numEvents := 1
	fbIndex := "logs-generic-default"
	fbReceiverIndex := "logs-generic-default"

	inputFilePath := filepath.Join(tmpDir, "input.log")
	var inputContent bytes.Buffer
	for i := 0; i < numEvents; i++ {
		fmt.Fprintf(&inputContent, "Line %d\n", i)
	}
	err := os.WriteFile(inputFilePath, inputContent.Bytes(), 0o600)
	require.NoError(t, err, "failed to write data to temp file")

	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(inputFilePath)
			if err != nil {
				t.Logf("no data file to import at %s", inputFilePath)
				return
			}
			t.Logf("contents of input file: %s\n", string(contents))
		}
	})

	type configOptions struct {
		InputPath       string
		HomeDir         string
		ESEndpoint      string
		ESApiKey        string
		BeatsESApiKey   string
		FBReceiverIndex string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)

	configTemplate := `agent.logging.level: info
agent.logging.to_stderr: true
inputs:
  - id: filestream-filebeat
    type: filestream
    paths:
      - {{.InputPath}}
    prospector.scanner.fingerprint.enabled: false
    file_identity.native: ~
    use_output: default
    queue.mem.flush.timeout: 0s
    path.home: {{.HomeDir}}/filebeat
outputs:
  default:
    type: elasticsearch
    preset: latency
    hosts: [{{.ESEndpoint}}]
    api_key: {{.BeatsESApiKey}}
    compression_level: 0
receivers:
  filebeatreceiver:
    filebeat:
      inputs:
        - type: filestream
          id: filestream-fbreceiver
          enabled: true
          paths:
            - {{.InputPath}}
          prospector.scanner.fingerprint.enabled: false
          file_identity.native: ~
    processors:
      - add_host_metadata: ~
      - add_cloud_metadata: ~
      - add_fields:
          fields:
            dataset: generic
            namespace: default
            type: logs
          target: data_stream
      - add_fields:
          fields:
            dataset: generic
          target: event
    output:
      otelconsumer:
    logging:
      level: info
      selectors:
        - '*'
    path.home: {{.HomeDir}}/fbreceiver
    queue.mem.flush.timeout: 0s
exporters:
  debug:
    use_internal_logger: false
    verbosity: detailed
  elasticsearch/log:
    endpoints:
      - {{.ESEndpoint}}
    compression: none
    api_key: {{.ESApiKey}}
    logs_index: {{.FBReceiverIndex}}
    sending_queue:
      wait_for_result: true # Avoid losing data on shutdown
      block_on_overflow: true
      batch:
        flush_timeout: 1s
service:
  pipelines:
    logs:
      receivers:
        - filebeatreceiver
      exporters:
        - elasticsearch/log
        - debug
  telemetry:
    metrics:
      level: none
`

	beatsApiKey, err := getDecodedApiKey(esApiKey)
	require.NoError(t, err, "error decoding api key")

	var configBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			configOptions{
				InputPath:       inputFilePath,
				HomeDir:         tmpDir,
				ESEndpoint:      esEndpoint,
				ESApiKey:        esApiKey.Encoded,
				BeatsESApiKey:   beatsApiKey,
				FBReceiverIndex: fbReceiverIndex,
			}))
	configContents := configBuffer.Bytes()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("Contents of agent config file:\n%s\n", string(configContents))
		}
	})

	// Now we can actually create the fixture and run it
	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()

	err = fixture.Prepare(ctx)
	require.NoError(t, err)
	err = fixture.Configure(ctx, configContents)
	require.NoError(t, err)

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)
	cmd.WaitDelay = 1 * time.Second

	var output strings.Builder
	cmd.Stderr = &output
	cmd.Stdout = &output

	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 1*time.Minute, 1*time.Second)

	var docs estools.Documents
	actualHits := &struct {
		Hits int
	}{}
	require.EventuallyWithT(t,
		func(collect *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			docs, err = estools.GetLogsForIndexWithContext(findCtx, info.ESClient, ".ds-"+fbIndex+"*", map[string]interface{}{
				"log.file.path": inputFilePath,
			})
			require.NoError(collect, err)

			actualHits.Hits = docs.Hits.Total.Value

			assert.Equal(collect, numEvents*2, actualHits.Hits) // filebeat + fbreceiver
		},
		1*time.Minute, 1*time.Second,
		"Expected %d logs in elasticsearch, got: %v", numEvents, actualHits)

	doc1 := docs.Hits.Hits[0].Source
	doc2 := docs.Hits.Hits[1].Source
	// Unlike in RuntimeComparisonIgnoredFields, elastic_agent.* is compared: the agent sets it on both documents, on
	// the fbreceiver one through the processor it adds to the logs pipelines from the otel configuration.
	ignoredFields := []string{
		"@timestamp",
		"agent.ephemeral_id",
		// The fbreceiver sets the agent section itself, with its own ID, so the agent doesn't add one.
		"agent.id",
		// Beat receivers managed by the agent report the version of libbeat instead of the agent's version, so
		// this differs whenever the beats version doesn't match the agent's.
		"agent.version",
		"event.ingested",
		// only in fbreceiver doc
		"agent.otelcol.component.id",
		"agent.otelcol.component.kind",
	}

	AssertMapsEqual(t, doc1, doc2, ignoredFields, "expected documents to be equal")
	assert.NotEmpty(t, mapstr.M(doc1).Flatten()["elastic_agent.id"], "expected elastic_agent.id to be set")
	cancel()
	_ = cmd.Wait()
}

func TestHybridAgentGlobalProcessors(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})
	tmpDir := t.TempDir()
	numEvents := 1
	fbIndex := "logs-generic-default"

	inputFilePath := filepath.Join(tmpDir, "input.log")
	var inputContent bytes.Buffer
	for i := 0; i < numEvents; i++ {
		fmt.Fprintf(&inputContent, "Line %d\n", i)
	}
	err := os.WriteFile(inputFilePath, inputContent.Bytes(), 0o600)
	require.NoError(t, err, "failed to write data to temp file")

	t.Cleanup(func() {
		if t.Failed() {
			contents, err := os.ReadFile(inputFilePath)
			if err != nil {
				t.Logf("no data file to import at %s", inputFilePath)
				return
			}
			t.Logf("contents of input file: %s\n", string(contents))
		}
	})

	type configOptions struct {
		InputPath     string
		HomeDir       string
		ESEndpoint    string
		BeatsESApiKey string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)

	configTemplate := `agent:
  grpc:
    port: 0
  internal:
    runtime:
      default: otel
  logging:
    level: info
    to_stderr: true
inputs:
  - id: filestream-filebeat
    type: filestream
    paths:
      - {{.InputPath}}
    prospector.scanner.fingerprint.enabled: false
    file_identity.native: ~
    use_output: default
    queue.mem.flush.timeout: 0s
    path.home: {{.HomeDir}}/filebeat
outputs:
  default:
    type: elasticsearch
    preset: latency
    hosts: [{{.ESEndpoint}}]
    api_key: {{.BeatsESApiKey}}
    compression_level: 0
    processors:
      - beat/host
      - beat/field
      - batch
processors:
  beat/host:
    processors:
      - add_host_metadata: ~
  beat/field:
    processors:
      - add_fields:
          fields:
            custom_field: "custom-value"
  batch:
`

	beatsApiKey, err := getDecodedApiKey(esApiKey)
	require.NoError(t, err, "error decoding api key")

	var configBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			configOptions{
				InputPath:     inputFilePath,
				HomeDir:       tmpDir,
				ESEndpoint:    esEndpoint,
				BeatsESApiKey: beatsApiKey,
			}))
	configContents := configBuffer.Bytes()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("Contents of agent config file:\n%s\n", string(configContents))
		}
	})

	// Now we can actually create the fixture and run it
	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()

	err = fixture.Prepare(ctx)
	require.NoError(t, err)
	err = fixture.Configure(ctx, configContents)
	require.NoError(t, err)

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)
	cmd.WaitDelay = 1 * time.Second

	var output strings.Builder
	cmd.Stderr = &output
	cmd.Stdout = &output

	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 1*time.Minute, 1*time.Second)

	var docs estools.Documents
	actualHits := &struct {
		Hits int
	}{}
	require.EventuallyWithT(t,
		func(collect *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			docs, err = estools.GetLogsForIndexWithContext(findCtx, info.ESClient, ".ds-"+fbIndex+"*", map[string]interface{}{
				"log.file.path": inputFilePath,
			})
			require.NoError(collect, err)

			actualHits.Hits = docs.Hits.Total.Value

			assert.Equal(collect, numEvents, actualHits.Hits)
		},
		1*time.Minute, 1*time.Second,
		"Expected %d logs in elasticsearch, got: %v", numEvents, actualHits)

	require.Equal(t, 1, len(docs.Hits.Hits), "should have exactly 1 document")
	doc := mapstr.M(docs.Hits.Hits[0].Source)

	_, err = doc.GetValue("host.architecture")
	require.NoError(t, err, "document should include host.architecture added by add_host_metadata processor")

	customFieldValue, err := doc.GetValue("fields.custom_field")
	require.NoError(t, err, "document should include custom_field added by add_fields processor")
	require.Equal(t, "custom-value", customFieldValue, "custom_field should be equal to custom-value")
}

// AssertMapsEqual and AssertMapstrKeysEqual are defined in assert_tools.go

func TestFBOtelRestartE2E(t *testing.T) {
	// This test ensures that filebeatreceiver is able to deliver logs even
	// in advent of a collector restart.
	// The input is a file that is being appended to n times during the test.
	// It starts a filebeat receiver, waits for some logs and then stops it.
	// It then restarts the collector for the remaining of the test.
	// At the end it asserts that the unique number of logs in ES is equal to the number of
	// lines in the input file.
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	tmpDir := aTesting.TempDir(t, "..", "..", "..", "build")

	inputFile, err := os.CreateTemp(tmpDir, "input.txt")
	require.NoError(t, err, "failed to create temp file to hold data to ingest")
	inputFilePath := inputFile.Name()

	// Create the otel configuration file
	type otelConfigOptions struct {
		InputPath  string
		HomeDir    string
		ESEndpoint string
		ESApiKey   string
		Index      string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)

	// Use a unique index to avoid conflicts with other parallel runners
	index := strings.ToLower("logs-generic-default-" + randStr(8))
	otelConfigTemplate := `receivers:
  filebeatreceiver:
    filebeat:
      inputs:
        - type: filestream
          id: filestream-end-to-end
          enabled: true
          paths:
            - {{.InputPath}}
          parsers:
            - ndjson:
                document_id: "id"
          prospector.scanner.fingerprint.enabled: false
          file_identity.native: ~
    logging:
      level: info
      selectors:
        - '*'
    path.home: {{.HomeDir}}
    path.logs: {{.HomeDir}}
    queue.mem.flush.timeout: 0s
exporters:
  debug:
    use_internal_logger: false
    verbosity: detailed
  elasticsearch/log:
    endpoints:
      - {{.ESEndpoint}}
    api_key: {{.ESApiKey}}
    logs_index: {{.Index}}
    sending_queue:
      wait_for_result: true # Avoid losing data on shutdown
      block_on_overflow: true
      batch:
        flush_timeout: 1s
    logs_dynamic_id:
      enabled: true
service:
  pipelines:
    logs:
      receivers:
        - filebeatreceiver
      exporters:
        - elasticsearch/log
        #- debug
  telemetry:
    metrics:
      level: none
    logs:
      level: DEBUG
      encoding: json
      disable_stacktrace: true
      # Save the logs in a file that is kept if the test fails
      output_paths:
        - {{.HomeDir}}/elastic-agent-logs.ndjson
      error_output_paths:
        - {{.HomeDir}}/elastic-agent-error-logs.ndjosn
`
	otelConfigPath := filepath.Join(tmpDir, "otel.yml")
	var otelConfigBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("otelConfig").Parse(otelConfigTemplate)).Execute(&otelConfigBuffer,
			otelConfigOptions{
				InputPath:  inputFilePath,
				HomeDir:    tmpDir,
				ESEndpoint: esEndpoint,
				ESApiKey:   esApiKey.Encoded,
				Index:      index,
			}))
	require.NoError(t, os.WriteFile(otelConfigPath, otelConfigBuffer.Bytes(), 0o600))

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version(), aTesting.WithAdditionalArgs([]string{"--config", otelConfigPath}))
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	// Write logs to input file
	var inputLinesCounter atomic.Int64
	var stopInputWriter atomic.Bool
	go func() {
		for i := 0; ; i++ {
			if stopInputWriter.Load() {
				break
			}

			_, err = fmt.Fprintf(inputFile, `{"id": "%d", "message": "%d"}`, i, i)
			assert.NoErrorf(t, err, "failed to write line %d to temp file", i)
			_, err = inputFile.Write([]byte("\n"))
			assert.NoError(t, err, "failed to write newline to temp file")
			inputLinesCounter.Add(1)
			time.Sleep(100 * time.Millisecond)
		}
		err = inputFile.Close()
		assert.NoError(t, err, "failed to close input file")
	}()

	// Start the collector, ingest some logs and then stop it
	stoppedCh := make(chan int, 1)
	fCtx, cancel := context.WithDeadline(ctx, time.Now().Add(1*time.Minute))
	go func() {
		err = fixture.RunOtelWithClient(fCtx)
		cancel()
		assert.Conditionf(t, func() bool {
			return err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
		}, "unexpected error: %v", err)
		close(stoppedCh)
	}()

	require.EventuallyWithT(
		t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
			defer findCancel()

			docs, err := estools.GetLogsForIndexWithContext(findCtx, info.ESClient, ".ds-"+index+"*", map[string]any{
				"log.file.path": inputFilePath,
			})
			require.NoError(ct, err)
			got := docs.Hits.Total.Value

			require.GreaterOrEqual(ct, got, 10, "")
		},
		time.Minute,
		time.Second,
		"Expecting to ingest at least 10 logs")
	cancel()

	select {
	case <-stoppedCh:
	case <-time.After(30 * time.Second):
		require.Fail(t, "expected the collector to have stopped")
	}

	// Stop generating input data
	stopInputWriter.Store(true)

	// start the collector again for the remaining of the test
	var fixtureWg sync.WaitGroup
	fixtureWg.Add(1)
	fCtx, cancel = context.WithDeadline(ctx, time.Now().Add(5*time.Minute))
	go func() {
		defer fixtureWg.Done()
		err = fixture.RunOtelWithClient(fCtx)
	}()

	require.EventuallyWithT(
		t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
			defer findCancel()

			docs, err := estools.GetLogsForIndexWithContext(findCtx, info.ESClient, ".ds-"+index+"*", map[string]any{
				"log.file.path": inputFilePath,
			})
			require.NoError(ct, err)

			uniqueIngestedLogs := make(map[string]struct{})
			for _, hit := range docs.Hits.Hits {
				message, found := hit.Source["message"]
				require.True(ct, found, "expected message field in document %q", hit.Source)
				msg, ok := message.(string)
				require.True(ct, ok, "expected message field to be a string, got %T", message)
				require.NotContainsf(ct, uniqueIngestedLogs, msg, "found duplicated log message %q", msg)
				uniqueIngestedLogs[msg] = struct{}{}
			}

			want := inputLinesCounter.Load()
			got := docs.Hits.Total.Value
			require.EqualValues(ct, want, got, "expecting %d hits got %d hits", want, got)
		},
		20*time.Second,
		time.Second,
		"Did not find the expected number of logs")

	cancel()
	fixtureWg.Wait()
	require.True(t, err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded), "Retrieved unexpected error: %s", err.Error())
}

func TestOtelBeatsAuthExtension(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			// {Type: define.Windows}, we don't support otel on Windows yet
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	// Create the otel configuration file
	type otelConfigOptions struct {
		ESEndpoint string
		ESApiKey   string
		Index      string
		CAFile     string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)
	index := "logs-integration-" + info.Namespace

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	// create ca-cert
	caCert, err := tlscommontest.GenCA()
	if err != nil {
		t.Fatalf("could not generate root CA certificate: %s", err)
	}

	caFilePath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFilePath, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caCert.Leaf.Raw}), 0o777))

	// we pass an incorrect CA to es-exporter
	// but we expect beatsauthextension to replace the exporter's
	// roundtripper with how beats implements it (with given http configuration block)
	// hence we expect events to be indexed to elasticsearch
	// if authextension is not used - this test fails
	otelConfigTemplate := `
extensions:
  beatsauth:
    ssl:
     enabled: true
     verification_mode: none
receivers:
  metricbeatreceiver:
    metricbeat:
      modules:
        - module: system
          enabled: true
          period: 1s
          processes:
            - '.*'
          metricsets:
            - cpu
    queue.mem.flush.timeout: 0s
exporters:
  elasticsearch/log:
    endpoints:
      - {{.ESEndpoint}}
    api_key: {{.ESApiKey}}
    logs_index: {{.Index}}
    sending_queue:
      wait_for_result: true # Avoid losing data on shutdown
      block_on_overflow: true
      batch:
        flush_timeout: 1s
        min_size: 1
    tls:
      ca_file: {{ .CAFile }}
    auth:
      authenticator: beatsauth
service:
  extensions: [beatsauth]
  pipelines:
    logs:
      receivers:
        - metricbeatreceiver
      exporters:
        - elasticsearch/log
  telemetry:
    metrics:
      level: none
`
	var otelConfigBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("otelConfig").Parse(otelConfigTemplate)).Execute(&otelConfigBuffer,
			otelConfigOptions{
				ESEndpoint: esEndpoint,
				ESApiKey:   esApiKey.Encoded,
				Index:      index,
				CAFile:     caFilePath,
			}))

	// configure elastic-agent.yml
	err = fixture.Configure(ctx, otelConfigBuffer.Bytes())
	require.NoError(t, err)

	// prepare agent command
	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output

	// start elastic-agent
	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 30*time.Second, 1*time.Second)

	// Make sure find the logs
	actualHits := &struct{ Hits int }{}
	require.EventuallyWithT(t,
		func(collect *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			docs, err := estools.GetLogsForIndexWithContext(findCtx, info.ESClient, ".ds-"+index+"*", map[string]interface{}{
				"metricset.name": "cpu",
			})
			require.NoError(collect, err)

			actualHits.Hits = docs.Hits.Total.Value
			assert.GreaterOrEqual(collect, actualHits.Hits, 1)
		},
		2*time.Minute, 1*time.Second,
		"Expected at least %d logs, got %v", 1, actualHits)

	cancel()
}

func TestOtelBeatsAuthExtensionInvalidCertificates(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			// {Type: define.Windows}, we don't support otel on Windows yet
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	// Create the otel configuration file
	type otelConfigOptions struct {
		ESEndpoint string
		ESApiKey   string
		Index      string
	}
	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)
	index := "logs-integration-" + info.Namespace

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	otelConfigTemplate := `
extensions:
  beatsauth:
    continue_on_error: true
    ssl:
      enabled: true
      verification_mode: none
      certificate: /nonexistent.pem
      key: /nonexistent.key
      key_passphrase: null
      key_passphrase_path: null
receivers:
  metricbeatreceiver:
    metricbeat:
      modules:
        - module: system
          enabled: true
          period: 1s
          processes:
            - '.*'
          metricsets:
            - cpu
    queue.mem.flush.timeout: 0s
exporters:
  elasticsearch/log:
    endpoints:
      - {{.ESEndpoint}}
    api_key: {{.ESApiKey}}
    logs_index: {{.Index}}
    sending_queue:
      wait_for_result: true # Avoid losing data on shutdown
      block_on_overflow: true
      batch:
        flush_timeout: 1s
        min_size: 1
    auth:
      authenticator: beatsauth
service:
  extensions: [beatsauth]
  pipelines:
    logs:
      receivers:
        - metricbeatreceiver
      exporters:
        - elasticsearch/log
  telemetry:
    metrics:
      level: none
`
	var otelConfigBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("otelConfig").Parse(otelConfigTemplate)).Execute(&otelConfigBuffer,
			otelConfigOptions{
				ESEndpoint: esEndpoint,
				ESApiKey:   esApiKey.Encoded,
				Index:      index,
			}))

	// configure elastic-agent.yml
	err = fixture.Configure(ctx, otelConfigBuffer.Bytes())
	require.NoError(t, err)

	// prepare agent command
	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output

	// start elastic-agent
	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var statusErr error
		status, statusErr := fixture.ExecStatus(ctx)
		assert.NoError(collect, statusErr)
		require.NotNil(collect, status.Collector)
		require.NotNil(collect, status.Collector.ComponentStatusMap)

		pipelines, exists := status.Collector.ComponentStatusMap["pipeline:logs"]
		require.True(collect, exists)

		receiver, exists := pipelines.ComponentStatusMap["receiver:metricbeatreceiver"]
		require.True(collect, exists)
		require.EqualValues(collect, receiver.Status, cproto.State_HEALTHY)

		exporter, exists := pipelines.ComponentStatusMap["exporter:elasticsearch/log"]
		require.True(collect, exists)
		require.EqualValues(collect, exporter.Status, cproto.State_DEGRADED)
	}, 2*time.Minute, 5*time.Second)

	cancel()
}

func TestOutputStatusReporting(t *testing.T) {
	define.Require(t, define.Requirements{
		Sudo:  true,
		Group: integration.Default,
		Local: false,
		Stack: nil,
		OS: []define.OS{
			{Type: define.Windows},
			{Type: define.Linux},
			{Type: define.Darwin},
		},
	})

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	// Create the otel configuration file
	type otelConfigOptions struct {
		StatusReportingEnabled bool
	}
	configTemplate := `
inputs:
  - type: system/metrics
    id: http-metrics-test
    use_output: default
    streams:
    - metricsets:
       - cpu
      period: 1s
      data_stream:
        dataset: e2e
      namespace: "json_namespace"
agent.reload:
  period: 1s
outputs:
  default:
    type: elasticsearch
    hosts: [http://localhost:9200]
    api_key: placeholder
    preset: latency
    status_reporting:
      enabled: {{.StatusReportingEnabled}}
`

	var configBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			otelConfigOptions{
				StatusReportingEnabled: true,
			}))
	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()

	installOpts := aTesting.InstallOpts{
		NonInteractive: true,
		Privileged:     true,
		Force:          true,
		Develop:        true,
	}

	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)

	output, err := fixture.InstallWithoutEnroll(ctx, &installOpts)
	require.NoErrorf(t, err, "error install withouth enroll: %s\ncombinedoutput:\n%s", err, string(output))

	require.Eventually(t, func() bool {
		status, err := fixture.ExecStatus(ctx)
		if err != nil {
			t.Logf("waiting for agent degraded: %s", err.Error())
			return false
		}
		return status.State == int(cproto.State_DEGRADED)
	}, 30*time.Second, 1*time.Second)

	// Disable status reporting.
	// This should result in HEALTHY state
	configBuffer.Reset()
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			otelConfigOptions{
				StatusReportingEnabled: false,
			}))
	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 1*time.Minute, 1*time.Second)

	// Enabled status reporting and keep using localhost.
	// This should result in DEGRADED state
	configBuffer.Reset()
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			otelConfigOptions{
				StatusReportingEnabled: true,
			}))
	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		status, err := fixture.ExecStatus(ctx)
		if err != nil {
			t.Logf("waiting for agent degraded: %s", err.Error())
			return false
		}
		return status.State == int(cproto.State_DEGRADED)
	}, 30*time.Second, 1*time.Second)

	combinedOutput, err := fixture.Uninstall(ctx, &aTesting.UninstallOpts{Force: true})
	require.NoErrorf(t, err, "error uninstalling classic agent monitoring, err: %s, combined output: %s", err, string(combinedOutput))
}

// This tests that live reloading the log level works correctly
func TestLogReloading(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		Stack: &define.Stack{},
	})

	// Flow of the test
	// 1. Start elastic-agent with debug logs
	// 2. Change the log level to info without restarting
	// 3. Ensure no debug logs are printed
	// 4. Set service::telemetry::logs::level: debug
	// 5. Ensure service::telemetry::logs::level is given precedence even when agent logs are set to info

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	logConfig := `
outputs:
  default:
    type: elasticsearch
    hosts:
      - %s
    preset: balanced
    protocol: http
agent.logging.level: %s
agent.grpc.port: 6793
agent.monitoring.enabled: true
agent.logging.to_stderr: true
agent.reload:
  period: 1s
`

	esURL := integration.StartMockES(t, 0, 0, 0, 0)
	// start with debug logs
	cfg := fmt.Sprintf(logConfig, esURL.String(), "debug")

	require.NoError(t, fixture.Configure(ctx, []byte(cfg)))

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	if err != nil {
		t.Fatalf("cannot prepare Elastic-Agent command: %s", err)
	}

	observer, zapLogs := observer.New(zap.DebugLevel)
	logger := zap.New(observer)
	zapWriter := &ZapWriter{logger: logger, level: zap.InfoLevel}
	cmd.Stderr = zapWriter
	cmd.Stdout = zapWriter

	require.NoError(t, cmd.Start())

	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 30*time.Second, 1*time.Second)

	// Make sure the Elastic-Agent process is not running before
	// exiting the test
	t.Cleanup(func() {
		// Ignore the error because we cancelled the context,
		// and that always returns an error
		_ = cmd.Wait()
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			zapLogs.All()
		}
	})

	require.Eventually(t, func() bool {
		// we ensure OTel runtime inputs have started with correct level
		// and not just agent logs
		return (zapLogs.FilterMessageSnippet("otelcol.component.kind").FilterMessageSnippet(`"log.level":"debug"`).Len() > 1)
	}, 1*time.Minute, 10*time.Second, "could not find debug logs")

	// set agent.logging.level: info
	cfg = fmt.Sprintf(logConfig, esURL.String(), "info")
	require.NoError(t, fixture.Configure(ctx, []byte(cfg)))

	// wait for elastic agent to be healthy and OTel collector to reload configuration
	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return zapLogs.FilterMessageSnippet("Everything is ready. Begin running and processing data").Len() > 1
	}, 90*time.Second, 10*time.Second, "elastic-agent was not healthy after log level changed to info")

	// this debug log should not be present again after re-loading
	require.Equal(t, 1, zapLogs.FilterMessageSnippet(`Starting health check extension V2`).Len())

	// set collector logs to debug
	logConfig = logConfig + `
service:
  telemetry:
    logs:
      level: debug
`

	// reset zap logs
	zapLogs.TakeAll()

	// add service::telemetry::logs::level:debug
	cfg = fmt.Sprintf(logConfig, esURL.String(), "info")
	require.NoError(t, fixture.Configure(ctx, []byte(cfg)))

	// wait for elastic agent to be healthy and OTel collector to re-start
	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return zapLogs.FilterMessageSnippet("Everything is ready. Begin running and processing data").Len() > 0
	}, 1*time.Minute, 10*time.Second, "elastic-agent is not healthy after collector log level was set")

	require.Eventually(t, func() bool {
		// we ensure inputs have reloaded with correct level
		// and not just agent logs
		return (zapLogs.FilterMessageSnippet("otelcol.component.kind").FilterMessageSnippet(`"log.level":"debug"`).Len() > 1)
	}, 1*time.Minute, 10*time.Second, "collector setting for log level was not given precedence")
}

func TestMonitoringReceiver(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	indexName := strings.ToLower("logs-generic-default-" + info.Namespace)

	esHost, err := integration.GetESHost()
	require.NoError(t, err, "failed to get ES host")
	require.True(t, len(esHost) > 0)

	esClient := info.ESClient
	require.NotNil(t, esClient)
	esApiKey := createESApiKey(t, esClient)

	cfg := `
agent.logging.to_stderr: true
receivers:
  elasticmonitoringreceiver:
    interval: 3s
connectors:
  elasticmonitoringconnector: {}
exporters:
  elasticsearch/1:
    endpoints:
      - {{.ESEndpoint}}
    api_key: {{.ESApiKey}}
    max_conns_per_host: 1
    logs_index: {{.Index}}
    retry:
      enabled: true
      initial_interval: 1s
      max_interval: 1m0s
      max_retries: 3
    sending_queue:
      batch:
        flush_timeout: 10s
        max_size: 1
        min_size: 1
        sizer: items
      block_on_overflow: true
      enabled: true
      num_consumers: 1
      queue_size: 3200
      wait_for_result: true
processors:
  elasticmonitoringprocessor: {}
  beat/1:
    processors:
      - add_host_metadata: null

service:
  pipelines:
    metrics:
      receivers: [elasticmonitoringreceiver]
      processors: [elasticmonitoringprocessor]
      exporters: [elasticmonitoringconnector]
    logs:
      receivers: [elasticmonitoringconnector]
      processors: [beat/1]
      exporters:
        - elasticsearch/1
`

	configParams := struct {
		ESEndpoint string
		ESApiKey   string
		Index      string
	}{
		ESEndpoint: esHost,
		ESApiKey:   esApiKey.Encoded,
		Index:      indexName,
	}

	var configBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("config").Parse(cfg)).Execute(&configBuffer, configParams),
	)

	// Create fixture and prepare agent
	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	defer cancel()
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)
	cmd.WaitDelay = 1 * time.Second

	output := strings.Builder{}
	cmd.Stderr = &output
	cmd.Stdout = &output

	require.NoError(t, cmd.Start(), "could not start otel collector")

	t.Cleanup(func() {
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.Eventually(t, func() bool {
		err = fixture.IsHealthy(ctx)
		if err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 1*time.Minute, 1*time.Second)

	// The monitoring connector emits bodymap logs, so the agent adds its identity to them.
	agentStatus, err := fixture.ExecStatus(ctx)
	require.NoError(t, err, "failed to get agent status")
	require.NotEmpty(t, agentStatus.Info.ID, "agent status should include the agent ID")
	hostname, err := os.Hostname()
	require.NoError(t, err, "couldn't get local hostname")

	// Wait for monitoring events to be indexed in Elasticsearch
	var docs estools.Documents
	require.EventuallyWithT(
		t,
		func(c *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer findCancel()

			result, err := estools.GetAllLogsForIndexWithContext(
				findCtx,
				esClient,
				".ds-"+indexName+"*")
			require.NoError(c, err)
			require.Equalf(
				c,
				2,
				result.Hits.Total.Value,
				"expecting exactly 2 monitoring events, got %d",
				result.Hits.Total.Value)
			docs = result
		},
		90*time.Second,
		100*time.Millisecond,
		"did not find the expected number of monitoring events")

	require.Equal(t, 2, len(docs.Hits.Hits), "should have exactly 2 monitoring documents")
	var ev mapstr.M
	ev = docs.Hits.Hits[0].Source

	// Check the hostname first (add_host_metadata is noisy so we exclude
	// its entire subtree from the diff below)
	reportedHostname, err := ev.GetValue("host.name")
	assert.NoError(t, err, "monitoring events should include host.name")
	if err == nil {
		assert.Equal(t, reportedHostname, hostname, "monitoring event host.name should match hostname")
	}
	_ = ev.Delete("host")

	ev = ev.Flatten()

	require.NotEmpty(t, ev["@timestamp"], "expected @timestamp to be set")
	require.NoError(t, ev.Delete("@timestamp"))
	require.Greater(t, ev["beat.stats.libbeat.output.write.bytes"], float64(0))
	require.NoError(t, ev.Delete("beat.stats.libbeat.output.write.bytes"))

	expected := mapstr.M{
		"beat.stats.libbeat.pipeline.queue.max_events":    float64(3200),
		"beat.stats.libbeat.pipeline.queue.filled.events": float64(0),
		"beat.stats.libbeat.pipeline.queue.filled.pct":    float64(0),
		"beat.stats.libbeat.output.events.total":          float64(1),
		"beat.stats.libbeat.output.events.active":         float64(0),
		"beat.stats.libbeat.output.events.acked":          float64(1),
		"beat.stats.libbeat.output.events.dropped":        float64(0),
		"beat.stats.libbeat.output.events.batches":        float64(1),
		"component.id":           "elasticsearch/1",
		"agent.id":               agentStatus.Info.ID,
		"agent.name":             hostname,
		"agent.type":             "otelcol",
		"agent.version":          agentStatus.Info.Version,
		"elastic_agent.id":       agentStatus.Info.ID,
		"elastic_agent.snapshot": agentStatus.Info.Snapshot,
		"elastic_agent.version":  agentStatus.Info.Version,
	}

	require.Empty(t, cmp.Diff(expected, ev), "metrics do not match expected values")

	cancel()
}

func TestOtelElasticsearchStateStore_Agentless(t *testing.T) {
	// This needs to be the first statement in the test body. staticcheck reports info as unused while the test is
	// skipped (SA4006), but not on every platform, so nolintlint would report the directive as unused on the others.
	info := define.Require(t, define.Requirements{ //nolint:staticcheck,nolintlint // see above
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})
	t.Skip("Flaky test: https://github.com/elastic/elastic-agent/issues/13822")

	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)
	decodedApiKey, err := getDecodedApiKey(esApiKey)
	require.NoError(t, err)

	mock := newHTTPJSONCursorMockServer(t)
	defer mock.Close()

	type configOptions struct {
		ESEndpoint string
		ESApiKey   string
		InputURL   string
	}

	configTemplate := `
agent.internal.runtime.filebeat.httpjson: otel
agent.monitoring.enabled: false
inputs:
  - type: httpjson
    id: httpjson-es-state-store
    use_output: default
    streams:
      - id: httpjson-cursor-stream
        data_stream:
          dataset: httpjson_statestore
        request.url: {{.InputURL}}
        request.method: GET
        request.transforms:
          - set:
              target: url.params.since
              value: '[[.cursor.published]]'
              default: '[[formatDate (now (parseDuration "-24h")) "RFC3339"]]'
        cursor:
          published:
            value: '[[.last_event.published]]'
        interval: 5s
outputs:
  default:
    type: elasticsearch
    hosts: [{{.ESEndpoint}}]
    api_key: "{{.ESApiKey}}"
    preset: latency
agent.grpc:
  # listen address for the GRPC server that spawned processes connect back to.
   address: localhost
#   # port for the GRPC server that spawned processes connect back to.
   port: 6794

`
	var configBuffer bytes.Buffer
	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			configOptions{
				ESEndpoint: esEndpoint,
				ESApiKey:   decodedApiKey,
				InputURL:   mock.URL,
			}))

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	err = fixture.Prepare(ctx)
	require.NoError(t, err)

	err = fixture.Configure(ctx, configBuffer.Bytes())
	require.NoError(t, err)

	dataIndex := ".ds-logs-httpjson_statestore-*"

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)

	cmd.Env = append(os.Environ(), "AGENTLESS_ELASTICSEARCH_STATE_STORE_INPUT_TYPES=httpjson")

	output := &strings.Builder{}
	cmd.Stderr = output
	cmd.Stdout = output

	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = cmd.Wait()
		if t.Failed() {
			t.Log("Elastic-Agent output (1st run):")
			t.Log(output.String())
		}
	})

	// Wait for data to arrive in the data index
	require.EventuallyWithT(t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
			defer findCancel()

			docs, err := estools.GetAllLogsForIndexWithContext(findCtx, info.ESClient, dataIndex)
			assert.NoError(ct, err)
			assert.GreaterOrEqual(ct, docs.Hits.Total.Value, 1, "expected at least 1 event")
		},
		2*time.Minute, 1*time.Second, "expected data in the data index")

	// Wait for at least 2 polling cycles so the cursor is persisted to ES
	require.Eventually(t, func() bool {
		return mock.RequestCount() >= 2
	}, 60*time.Second, 1*time.Second, "expected at least 2 httpjson poll cycles")

	// Verify state exists in the agentless-state-* index
	require.EventuallyWithT(t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
			defer findCancel()

			docs, err := estools.GetAllLogsForIndexWithContext(findCtx, info.ESClient, "agentless-state-*")
			assert.NoError(ct, err)
			assert.GreaterOrEqual(ct, docs.Hits.Total.Value, 1, "expected state document in agentless-state-* index")
		},
		30*time.Second, 1*time.Second, "expected cursor state in agentless-state-* index")

	// Record the cursor timestamp just before stopping
	lastCursorBeforeStop := mock.LastSinceParam()
	require.False(t, lastCursorBeforeStop.IsZero(), "expected at least one 'since' parameter before stopping")
	t.Logf("cursor before stop: %s (request count: %d)", lastCursorBeforeStop.Format(time.RFC3339), mock.RequestCount())

	// Stop the first agent
	requestCountBeforeRestart := mock.RequestCount()
	cancel()
	_ = cmd.Wait()

	mock.MarkRestart()

	ctx, cancel = testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	cmd2, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err)

	cmd2.Env = append(os.Environ(), "AGENTLESS_ELASTICSEARCH_STATE_STORE_INPUT_TYPES=httpjson")

	output2 := &strings.Builder{}
	cmd2.Stderr = output2
	cmd2.Stdout = output2

	err = cmd2.Start()
	require.NoError(t, err)
	t.Cleanup(func() {
		if cmd2.Process != nil {
			_ = cmd2.Process.Kill()
		}
		_ = cmd2.Wait()
		if t.Failed() {
			t.Log("Elastic-Agent output (2nd run):")
			t.Log(output2.String())
		}
	})

	// Wait for the httpjson input to resume polling after restart
	require.Eventually(t, func() bool {
		return mock.RequestCount() > requestCountBeforeRestart
	}, 60*time.Second, 1*time.Second, "expected httpjson to resume polling after restart")

	// Verify the restored cursor: the first "since" parameter after restart
	// should be recent (within 5 minutes), NOT the default 24h-ago value.
	// If the cursor was not restored from ES, the httpjson input would fall
	// back to its default: formatDate (now (parseDuration "-24h")).
	firstSinceAfterRestart := mock.FirstSinceAfterRestart()
	require.False(t, firstSinceAfterRestart.IsZero(), "expected a 'since' parameter after restart")

	timeSinceCursor := time.Since(firstSinceAfterRestart)
	t.Logf("first 'since' after restart: %s (age: %s)", firstSinceAfterRestart.Format(time.RFC3339), timeSinceCursor)

	assert.Less(t, timeSinceCursor, 5*time.Minute,
		"restored cursor should be recent (within 5 minutes), not the default 24h ago; "+
			"got since=%s which is %s old", firstSinceAfterRestart.Format(time.RFC3339), timeSinceCursor)

	cancel()
}

// TestOtelElasticsearchStorageWithElasticsearchAuth verifies that the
// elasticsearch_storage extension persists the cel input state through the
// elasticsearchauth extension rather than the output's beatsauth extension.
// The output points at mock-es and only elasticsearchauth points at the real
// Elasticsearch, so the state can only reach it through elasticsearchauth.
func TestOtelElasticsearchStorageWithElasticsearchAuth(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			// {Type: define.Windows}, we don't support otel on Windows yet
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	esEndpoint, err := integration.GetESHost()
	require.NoError(t, err, "error getting elasticsearch endpoint")
	esApiKey := createESApiKey(t, info.ESClient)
	decodedApiKey, err := getDecodedApiKey(esApiKey)
	require.NoError(t, err)

	// Unique stream ID: it names the agentless-state-<id> index, so concurrent
	// runs against the same stack do not observe each other's state.
	inputID := "cel-esauth-" + strings.ReplaceAll(uuid.Must(uuid.NewV4()).String(), "-", "")
	stateIndex := "agentless-state-" + inputID
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 30*time.Second)
		defer cancel()

		res, err := info.ESClient.Indices.Delete(
			[]string{stateIndex},
			info.ESClient.Indices.Delete.WithContext(ctx),
			info.ESClient.Indices.Delete.WithIgnoreUnavailable(true),
		)
		if err != nil {
			t.Logf("failed to delete state index %s: %v", stateIndex, err)
			return
		}
		defer res.Body.Close()
		if res.IsError() {
			t.Logf("failed to delete state index %s: %s", stateIndex, res.String())
		}
	})

	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	// The storage extension takes its endpoints from its authenticator, so if it used
	// the output's beatsauth the state would be sent to mock-es instead.
	mockESURL := integration.StartMockES(t, 0, 0, 0, 0).String()

	type configOptions struct {
		ESEndpoint       string
		OutputEndpoint   string
		ESApiKey         string
		ESAuthEncodedKey string
		InputID          string
	}

	// The agent generates the elasticsearch_storage extension for the cel input and has to
	// point it at the elasticsearchauth extension of the policy instead of the output's beatsauth.
	configTemplate := `
agent.internal.runtime.filebeat.cel: otel
agent.monitoring.enabled: false
agent.grpc.port: 0
inputs:
  - type: cel
    id: cel-esauth
    use_output: default
    streams:
      - id: {{.InputID}}
        data_stream:
          dataset: cel_esauth
        interval: 1s
        resource.url: http://unused.invalid
        state:
          cursor:
            sequence: 0
        program: |
          {
            "events": [{
              "message": "cel-state-test",
              "sequence": state.cursor.sequence
            }],
            "cursor": {
              "sequence": int(state.cursor.sequence) + 1
            }
          }
outputs:
  default:
    type: elasticsearch
    hosts: [{{.OutputEndpoint}}]
    api_key: "{{.ESApiKey}}"
    preset: latency
extensions:
  elasticsearchauth/state:
    endpoints:
      - {{.ESEndpoint}}
    api_key: {{.ESAuthEncodedKey}}
`
	var configBuffer bytes.Buffer

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()
	require.NoError(t, fixture.Prepare(ctx))

	require.NoError(t,
		template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
			configOptions{
				ESEndpoint:       esEndpoint,
				OutputEndpoint:   mockESURL,
				ESApiKey:         decodedApiKey,
				ESAuthEncodedKey: esApiKey.Encoded,
				InputID:          inputID,
			}))

	require.NoError(t, fixture.Configure(ctx, configBuffer.Bytes()))

	cmd, err := fixture.PrepareAgentCommand(ctx, nil)
	require.NoError(t, err, "cannot prepare Elastic-Agent command")

	// The state store is only enabled for the listed input types.
	cmd.Env = append(os.Environ(), "AGENTLESS_ELASTICSEARCH_STATE_STORE_INPUT_TYPES=cel")

	output := &strings.Builder{}
	cmd.Stderr = output
	cmd.Stdout = output

	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log("Elastic-Agent output:")
			t.Log(output.String())
		}
	})

	require.Eventually(t, func() bool {
		if err := fixture.IsHealthy(ctx); err != nil {
			t.Logf("waiting for agent healthy: %s", err.Error())
			return false
		}
		return true
	}, 1*time.Minute, 1*time.Second, "agent did not become healthy")

	// Only elasticsearchauth/state points at this Elasticsearch, so finding the
	// incremented cursor here proves the storage extension authenticated through it.
	require.EventuallyWithT(t,
		func(ct *assert.CollectT) {
			findCtx, findCancel := context.WithTimeout(ctx, 10*time.Second)
			defer findCancel()

			docs, err := estools.GetAllLogsForIndexWithContext(findCtx, info.ESClient, stateIndex)
			require.NoError(ct, err, "searching %s", stateIndex)
			require.Equal(ct, 1, docs.Hits.Total.Value, "expected single state document in %s", stateIndex)

			v, ok := docs.Hits.Hits[0].Source["v"].(map[string]any)
			require.True(ct, ok, "expected state document 'v' object in %s", stateIndex)

			cursor, ok := v["cursor"].(map[string]any)
			require.True(ct, ok, "expected state document 'v.cursor' object in %s", stateIndex)

			seq, ok := cursor["sequence"].(float64)
			require.True(ct, ok, "expected numeric 'v.cursor.sequence' in %s", stateIndex)

			require.GreaterOrEqual(
				ct,
				seq,
				float64(1),
				"expected incremented cursor sequence in %s", stateIndex,
			)
		},
		1*time.Minute, 1*time.Second, "expected incremented cursor state in %s", stateIndex)

	cancel()
}

// httpJSONCursorMockServer is a test HTTP server for the httpjson input that
// tracks the "since" cursor parameter across requests and restarts.
type httpJSONCursorMockServer struct {
	URL    string
	server *http.Server

	mu                     sync.Mutex
	requestCount           int64
	lastSince              time.Time
	restartMarked          bool
	firstSinceAfterRestart time.Time
}

func newHTTPJSONCursorMockServer(t *testing.T) *httpJSONCursorMockServer {
	t.Helper()
	mock := &httpJSONCursorMockServer{}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mock.mu.Lock()
		mock.requestCount++

		// Parse the "since" query parameter sent by the httpjson cursor
		sinceParam := r.URL.Query().Get("since")
		if sinceParam != "" {
			if parsed, err := time.Parse(time.RFC3339, sinceParam); err == nil {
				mock.lastSince = parsed
				if mock.restartMarked && mock.firstSinceAfterRestart.IsZero() {
					mock.firstSinceAfterRestart = parsed
				}
			}
		}
		mock.mu.Unlock()

		// Respond with a JSON body containing "published" — the httpjson
		// cursor will store this and send it back as "since" next time.
		published := time.Now().UTC()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"message":"hello","published":"%s"}`, published.Format(time.RFC3339))
	})

	mock.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	lc := net.ListenConfig{}
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = mock.server.Serve(listener) }()
	mock.URL = fmt.Sprintf("http://%s", listener.Addr().String())

	return mock
}

func (m *httpJSONCursorMockServer) RequestCount() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requestCount
}

func (m *httpJSONCursorMockServer) LastSinceParam() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastSince
}

func (m *httpJSONCursorMockServer) MarkRestart() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restartMarked = true
}

func (m *httpJSONCursorMockServer) FirstSinceAfterRestart() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.firstSinceAfterRestart
}

func (m *httpJSONCursorMockServer) Close() {
	//nolint:forbidigo // no test context available in this method; t.Context() is not accessible here
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = m.server.Shutdown(ctx)
}

type ZapWriter struct {
	logger *zap.Logger
	level  zapcore.Level
}

func (w *ZapWriter) Write(p []byte) (n int, err error) {
	msg := strings.TrimSpace(string(p))
	if msg != "" {
		w.logger.Check(w.level, msg).Write()
		_ = w.logger.Sync()
	}
	return len(p), nil
}

func TestSystemMetricsWithKafkaOutput(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	const (
		oauthClientID     = "kafka-test-client"
		oauthClientSecret = "kafka-test-secret" //nolint:gosec // G101: dummy secret for the mock OAuth2 token server
	)
	tokenServer := newOAuth2TokenMockServer(t, oauthClientID, oauthClientSecret)

	bearerTokenFile := filepath.Join(t.TempDir(), "kafka-token")
	require.NoError(t, os.WriteFile(bearerTokenFile, []byte(unsecuredJWT("beats", time.Hour)), 0o600))

	_, currentFile, _, ok := runtime.Caller(0)
	require.True(t, ok, "failed to get current file path")
	kafkaPath := filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "beats", "testing", "environments", "docker", "kafka")

	composeContent := fmt.Sprintf(`
services:
  kafka:
    build: %s
    ports:
      - 9092:9092
      - 9093:9093
      - 9094:9094
      - 2181:2181
    environment:
      - KAFKA_ADVERTISED_HOST=localhost
`, kafkaPath)

	stack := newDockerCompose(t, composeContent)
	t.Cleanup(func() { _ = stack.down(context.Background()) }) //nolint:forbidigo // t.Context() is cancelled by cleanup time
	err := stack.up(t.Context())
	require.NoError(t, err)

	kafkaDocs := make(map[string]mapstr.M, 0)

	tableTests := []struct {
		name                string
		runtimeExperimental string
		namespace           string
		saslMechanism       string
		authType            string
	}{
		{name: "agent", runtimeExperimental: "process", namespace: "process", saslMechanism: "SCRAM-SHA-256"},
		{name: "otel", runtimeExperimental: "otel", namespace: "otel", saslMechanism: "SCRAM-SHA-256"},
		// Beats process runtime does not support OAUTHBEARER yet, so these are otel-only.
		{name: "otel-oauth2", runtimeExperimental: "otel", namespace: "otel-oauth2", saslMechanism: "OAUTHBEARER", authType: "oauth2client"},
		{name: "otel-bearertokenauth", runtimeExperimental: "otel", namespace: "otel-bearertokenauth", saslMechanism: "OAUTHBEARER", authType: "bearertoken"},
	}

	for _, tt := range tableTests {
		type otelConfigOptions struct {
			RuntimeExperimental string
			Namespace           string
			Broker              string
			CaCert              string
			SaslMechanism       string
			AuthType            string
			TokenURL            string
			ClientID            string
			ClientSecret        string
			TokenFile           string
		}

		fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
		require.NoError(t, err)
		configTemplate := `
agent.internal.runtime.output:
  kafka: {{.RuntimeExperimental}}
agent.grpc.port: 6799
inputs:
  - type: system/metrics
    id: system-metrics-test
    use_output: default
    streams:
    - metricsets:
       - cpu
      period: 1s
      data_stream:
        dataset: e2e
        namespace: {{.Namespace}}
outputs:
  default:
    type: kafka
    hosts: {{.Broker}}
    topic: '%{[data_stream.type]}-%{[data_stream.dataset]}-%{[data_stream.namespace]}'
    max_message_bytes: 1000000
    required_acks: 1
    broker_timeout: 30s
    queue.mem.flush.timeout: 1s
    ssl:
      certificate_authorities:
        - {{.CaCert}}
      supported_protocols:
       - TLSv1.3
      verification_mode: full
    protocol: https
{{- if eq .SaslMechanism "OAUTHBEARER"}}
    sasl.mechanism: OAUTHBEARER
    auth:
{{- if eq .AuthType "bearertoken"}}
      bearertoken:
        filename: "{{.TokenFile}}"
{{- else}}
      oauth2client:
        client_id: {{.ClientID}}
        client_secret: {{.ClientSecret}}
        token_url: "{{.TokenURL}}"
{{- end}}
{{- else}}
    username: beats
    password: KafkaTest
    sasl.mechanism: {{.SaslMechanism}}
{{- end}}
    headers:
    - some-key: some-value
    - some-key: another-value
agent.monitoring:
  metrics: false
  logs: false
  http:
    enabled: true
    port: 6790
`
		var configBuffer bytes.Buffer
		require.NoError(t,
			template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
				otelConfigOptions{
					RuntimeExperimental: tt.runtimeExperimental,
					Namespace:           tt.namespace,
					Broker:              "localhost:9093",
					CaCert:              filepath.Join(kafkaPath, "certs", "ca-cert"),
					SaslMechanism:       tt.saslMechanism,
					AuthType:            tt.authType,
					TokenURL:            tokenServer.URL,
					ClientID:            oauthClientID,
					ClientSecret:        oauthClientSecret,
					TokenFile:           bearerTokenFile,
				}))

		ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
		defer cancel()
		err = fixture.Prepare(ctx)
		require.NoError(t, err)

		err = fixture.Configure(ctx, configBuffer.Bytes())
		require.NoError(t, err)

		cmd, err := fixture.PrepareAgentCommand(ctx, nil)
		require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

		output := strings.Builder{}
		cmd.Stderr = &output
		cmd.Stdout = &output

		err = cmd.Start()
		require.NoError(t, err)

		t.Cleanup(func() {
			if t.Failed() {
				t.Log("Elastic-Agent output:")
				t.Log(output.String())
			}
		})

		require.Eventually(t, func() bool {
			err = fixture.IsHealthy(ctx)
			if err != nil {
				t.Logf("waiting for agent healthy: %s", err.Error())
				return false
			}
			return true
		}, 30*time.Second, 1*time.Second)

		consumer, err := sarama.NewConsumer([]string{"localhost:9094"}, sarama.NewConfig())
		require.NoError(t, err)

		partitionConsumer, err := consumer.ConsumePartition("metrics-e2e-"+tt.namespace, 0, sarama.OffsetNewest)
		require.NoError(t, err)

		// Make sure find the logs
		require.Eventually(t,
			func() bool {
				select {
				case msg := <-partitionConsumer.Messages():
					t.Logf("Received message: Topic=%s, Partition=%d, Offset=%d, Key=%s, Value=%s\n",
						msg.Topic, msg.Partition, msg.Offset, string(msg.Key), string(msg.Value))

					var docs mapstr.M
					err := json.Unmarshal(msg.Value, &docs)
					if err != nil {
						t.Logf("Error unmarshalling message value: %s", err)
					}
					kafkaDocs[tt.name] = docs
					return true
				default:
					t.Log("waiting for message from kafka...")
					return false
				}
			}, 2*time.Minute, 5*time.Second,
			"Expected at least 1 document")

		if tt.authType == "oauth2client" {
			require.Greater(t, tokenServer.RequestCount(), int64(0), "oauth2client should have fetched a token from the mock token endpoint")
		}

		cancel()
		_ = cmd.Wait()
	}

	t.Run("compare documents", func(t *testing.T) {
		agentDoc, agentOk := kafkaDocs["agent"]
		otelDoc, otelOk := kafkaDocs["otel"]
		require.True(t, agentOk, "missing document for agent")
		require.True(t, otelOk, "missing document for otel")

		ignoredFields := append(RuntimeComparisonIgnoredFields,
			"data_stream.namespace",
			"event.duration",
			// For Kafka, raw_index contains the destination topic which is different between the two runtimes.
			"@metadata.raw_index",
			"@metadata.version",
		)

		agentDoc = agentDoc.Flatten()
		otelDoc = otelDoc.Flatten()

		// system cpu metrics differ between runs
		StripNondeterminism(agentDoc, "cpu")
		StripNondeterminism(otelDoc, "cpu")

		AssertMapstrKeysEqual(t, agentDoc, otelDoc, []string{}, "expected documents keys to be equal for cpu metricset")
		AssertMapsEqual(t, agentDoc, otelDoc, ignoredFields, "expected documents to be equal for cpu metricset")

	})
}

func TestKafkaOutputPartitioningWithOtelRuntime(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	_, currentFile, _, ok := runtime.Caller(0)
	require.True(t, ok, "failed to get current file path")
	kafkaPath := filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "beats", "testing", "environments", "docker", "kafka")

	composeContent := fmt.Sprintf(`
services:
  kafka:
    build: %s
    ports:
      - 9092:9092
      - 9093:9093
      - 9094:9094
      - 2181:2181
    environment:
      - KAFKA_ADVERTISED_HOST=localhost
`, kafkaPath)

	stack := newDockerCompose(t, composeContent)
	t.Cleanup(func() { _ = stack.down(context.Background()) }) //nolint:forbidigo // t.Context() is cancelled by cleanup time
	err := stack.up(t.Context())
	require.NoError(t, err)

	// Each strategy gets its own topic.
	// The kafka server is configured with num.partitions=3 so every new topic has 3 partitions.
	tableTests := []struct {
		name            string
		topic           string
		partitionConfig string
		validate        func(*testing.T, []sarama.PartitionConsumer, map[int32]int)
	}{
		{
			name:  "random",
			topic: "metrics-e2e-partition-random",
			partitionConfig: `
    partition:
      random:
        group_events: 1`,
			validate: func(t *testing.T, partitionConsumers []sarama.PartitionConsumer, msgsByPartition map[int32]int) {
				require.Eventually(t,
					func() bool {
						for _, pc := range partitionConsumers {
							select {
							case msg := <-pc.Messages():
								msgsByPartition[msg.Partition]++
								return true
							default:
							}
						}
						return false
					},
					2*time.Minute, 5*time.Second,
					"expected at least 1 message with random partition strategy")
			},
		},
		{
			name:  "round_robin",
			topic: "metrics-e2e-partition-round-robin",
			partitionConfig: `
    partition:
      round_robin:
        group_events: 1`,
			validate: func(t *testing.T, partitionConsumers []sarama.PartitionConsumer, msgsByPartition map[int32]int) {
				require.Eventually(t,
					func() bool {
						for _, pc := range partitionConsumers {
							// Non-blocking drain of all currently buffered messages.
							for {
								select {
								case msg := <-pc.Messages():
									msgsByPartition[msg.Partition]++
								default:
									goto nextPC
								}
							}
						nextPC:
						}
						return len(msgsByPartition) >= 2
					},
					2*time.Minute, 5*time.Second,
					"expected round_robin to distribute messages across at least 2 of 3 partitions")
			},
		},
		{
			name:  "hash",
			topic: "metrics-e2e-partition-hash",
			partitionConfig: `
    partition:
      hash:
        random: true`,
			validate: func(t *testing.T, partitionConsumers []sarama.PartitionConsumer, msgsByPartition map[int32]int) {
				require.Eventually(t,
					func() bool {
						for _, pc := range partitionConsumers {
							select {
							case msg := <-pc.Messages():
								msgsByPartition[msg.Partition]++
								return true
							default:
							}
						}
						return false
					},
					2*time.Minute, 5*time.Second,
					"expected at least 1 message with hash partition strategy")
			},
		},
	}

	for _, tt := range tableTests {
		t.Run(tt.name, func(t *testing.T) {
			type configOptions struct {
				Topic           string
				PartitionConfig string
				CaCert          string
			}

			configTemplate := `
agent.internal.runtime.output:
  kafka: otel
agent.grpc.port: 6799
inputs:
  - type: system/metrics
    id: system-metrics-test
    use_output: default
    streams:
    - metricsets:
       - cpu
      period: 1s
      data_stream:
        dataset: e2e
        namespace: partitioning
outputs:
  default:
    type: kafka
    hosts: ["localhost:9093"]
    topic: '{{.Topic}}'
    max_message_bytes: 1000000
    required_acks: 1
    broker_timeout: 30s
    queue.mem.flush.timeout: 1s{{.PartitionConfig}}
    ssl:
      certificate_authorities:
        - {{.CaCert}}
      supported_protocols:
       - TLSv1.3
      verification_mode: full
    username: beats
    password: KafkaTest
    protocol: https
    sasl.mechanism: SCRAM-SHA-256
agent.monitoring:
  metrics: false
  logs: false
  http:
    enabled: true
    port: 6790
`

			var configBuffer bytes.Buffer
			require.NoError(t,
				template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer, configOptions{
					Topic:           tt.topic,
					PartitionConfig: tt.partitionConfig,
					CaCert:          filepath.Join(kafkaPath, "certs", "ca-cert"),
				}))

			fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
			require.NoError(t, err)

			ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
			defer cancel()

			err = fixture.Prepare(ctx)
			require.NoError(t, err)

			err = fixture.Configure(ctx, configBuffer.Bytes())
			require.NoError(t, err)

			cmd, err := fixture.PrepareAgentCommand(ctx, nil)
			require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

			agentOutput := strings.Builder{}
			cmd.Stderr = &agentOutput
			cmd.Stdout = &agentOutput

			err = cmd.Start()
			require.NoError(t, err)

			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("Elastic-Agent output for %s partition strategy:", tt.name)
					t.Log(agentOutput.String())
				}
			})

			require.Eventually(t, func() bool {
				err = fixture.IsHealthy(ctx)
				if err != nil {
					t.Logf("waiting for agent healthy: %s", err.Error())
					return false
				}
				return true
			}, 30*time.Second, 1*time.Second)

			// Connect to the unauthenticated plaintext listener (port 9094) for consuming.
			consumer, err := sarama.NewConsumer([]string{"localhost:9094"}, sarama.NewConfig())
			require.NoError(t, err)
			defer consumer.Close()

			// Wait for the agent to create the topic, then open partition consumers.
			// The server default num.partitions=3 means every auto-created topic has 3 partitions.
			var partitionConsumers []sarama.PartitionConsumer
			require.Eventually(t, func() bool {
				if len(partitionConsumers) > 0 {
					return true
				}
				pcs := make([]sarama.PartitionConsumer, 0, 3)
				for p := int32(0); p < 3; p++ {
					// OffsetOldest so we pick up messages already published while the agent was starting.
					pc, createErr := consumer.ConsumePartition(tt.topic, p, sarama.OffsetOldest)
					if createErr != nil {
						for _, existing := range pcs {
							existing.Close()
						}
						t.Logf("waiting for topic %s partition %d: %v", tt.topic, p, createErr)
						return false
					}
					pcs = append(pcs, pc)
				}
				partitionConsumers = pcs
				return true
			}, 2*time.Minute, 5*time.Second, "topic %s should be created by the agent", tt.topic)

			defer func() {
				for _, pc := range partitionConsumers {
					pc.Close()
				}
			}()

			tt.validate(t, partitionConsumers, make(map[int32]int))

			cancel()
			_ = cmd.Wait()
		})
	}
}

//go:embed testdata/pipelines.yml
var pipelineTemplate string

type TestLogConsumer struct {
	Msgs []string // store the logs as a slice of strings
}

func (g *TestLogConsumer) Accept(l testcontainers.Log) {
	g.Msgs = append(g.Msgs, string(l.Content))
}

// TestSystemMetricsWithLogstashOutput tests that system metrics can be sent to Logstash output
func TestSystemMetricsWithLogstashOutput(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		Local: true,
		OS: []define.OS{
			{Type: define.Linux},
			{Type: define.Darwin},
		},
		Stack: &define.Stack{},
	})

	tempDir := t.TempDir()
	pipeline := filepath.Join(tempDir, "pipelines.yml")
	require.NoError(t, os.WriteFile(pipeline, []byte(pipelineTemplate), 0o644))
	logstash_testdata := filepath.Join(tempDir, "logstash_testdata")
	require.NoError(t, os.Mkdir(logstash_testdata, 0o777))

	composeContent := fmt.Sprintf(`
services:
  init-logstash:
    image: busybox:latest
    user: "0:0"
    command: ["sh", "-c", "chown -R 1000:1000 /data && chmod 777 /data"]
    volumes:
      - %s:/data
    restart: "no"
  logstash:
    image: docker.elastic.co/logstash/logstash:9.2.2
    depends_on:
      init-logstash:
        condition: service_completed_successfully
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9600/_node/stats"]
      retries: 300
      interval: 1s
    volumes:
      - %s:/usr/share/logstash/config/pipelines.yml
      - %s:/usr/share/logstash/testdata
    ports:
      - 9600:9600
      - 5044:5044
      - 5055:5055
`, logstash_testdata, pipeline, logstash_testdata)

	stack := newDockerCompose(t, composeContent)
	t.Cleanup(func() { _ = stack.down(context.Background()) }) //nolint:forbidigo // t.Context() is cancelled by cleanup time
	// The logstash service has a healthcheck in the compose file; --wait handles readiness.
	err := stack.up(t.Context())
	require.NoError(t, err)

	// baseURL := "http://localhost:8082"
	logstash := make(map[string]mapstr.M, 0)

	type otelConfigOptions struct {
		RuntimeExperimental string
		TestCaseName        string
		Host                string
	}

	tableTests := []struct {
		name                string
		runtimeExperimental string
		host                string
	}{
		{name: "agent", runtimeExperimental: "process", host: "localhost:5044"},
		{name: "otel", runtimeExperimental: "otel", host: "localhost:5055"},
	}

	for _, tt := range tableTests {

		fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
		require.NoError(t, err)
		configTemplate := `
agent.logging.to_stderr: true
agent.internal.runtime.output:
  logstash: {{.RuntimeExperimental}}
agent.grpc.port: 6799
inputs:
  - type: system/metrics
    id: system-metrics-test
    use_output: default
    streams:
    - metricsets:
       - cpu
      period: 1s
      data_stream:
        dataset: e2e
      namespace: "json_namespace"
      processors:
      - add_host_metadata: ~
      - add_fields:
         target: ""
         fields:
           testcase: {{.TestCaseName}}
outputs:
  default:
    type: logstash
    hosts: ["{{.Host}}"]
    tls:
      insecure: true
agent.monitoring:
  metrics: false
  logs: false
  http:
    enabled: true
    port: 6790
`

		testCaseName := uuid.Must(uuid.NewV4()).String()
		var configBuffer bytes.Buffer
		require.NoError(t,
			template.Must(template.New("config").Parse(configTemplate)).Execute(&configBuffer,
				otelConfigOptions{
					RuntimeExperimental: tt.runtimeExperimental,
					TestCaseName:        testCaseName,
					Host:                tt.host,
				}))

		ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
		defer cancel()
		err = fixture.Prepare(ctx)
		require.NoError(t, err)

		err = fixture.Configure(ctx, configBuffer.Bytes())
		require.NoError(t, err, "cannot configure Elastic-Agent command: %w", err)

		cmd, err := fixture.PrepareAgentCommand(ctx, nil)
		require.NoError(t, err, "cannot prepare Elastic-Agent command: %w", err)

		output := strings.Builder{}
		cmd.Stderr = &output
		cmd.Stdout = &output

		err = cmd.Start()
		require.NoError(t, err)

		t.Cleanup(func() {
			if t.Failed() {
				t.Log("Elastic-Agent output:")
				t.Log(output.String())

				logCtx, logCancel := context.WithTimeout(context.Background(), 30*time.Second) //nolint:forbidigo // t.Context() is cancelled by cleanup time
				defer logCancel()

				rc, err := stack.serviceLogs(logCtx, "logstash")
				if err != nil {
					t.Logf("could not read logs from logstash container: %s", err.Error())
					return
				}
				defer rc.Close()
				data, err := io.ReadAll(rc)
				if err != nil {
					t.Logf("could not read logs from logstash container: %s", err.Error())
					return
				}
				t.Log("Logstash logs:")
				t.Log(string(data))
			}
		})

		require.Eventually(t, func() bool {
			err = fixture.IsHealthy(ctx)
			if err != nil {
				t.Logf("waiting for agent healthy: %s", err.Error())
				return false
			}
			return true
		}, 30*time.Second, 1*time.Second)

		outFileURL := filepath.Join(logstash_testdata, fmt.Sprintf("%s.json", testCaseName))

		// wait for logs to be published and for the file to contain a valid JSON record
		var outData mapstr.M
		require.EventuallyWithTf(t,
			func(ct *assert.CollectT) {
				data, err := os.ReadFile(outFileURL)
				if err != nil {
					// file not present yet
					return
				}
				outData = parseFirstJSONLine(data)
				assert.NotNil(ct, outData, "file exists but contains no JSON record yet")
			},
			2*time.Minute, 10*time.Second, "expected documents to be published to logstash output for %s mode", tt.name)

		logstash[tt.name] = outData

		cancel()
		_ = cmd.Wait()
	}

	agentDoc, agentOk := logstash["agent"]
	otelDoc, otelOk := logstash["otel"]

	require.True(t, agentOk, "missing document for agent")
	require.True(t, otelOk, "missing document for otel")

	ignoredFields := append(RuntimeComparisonIgnoredFields,
		"data_stream.namespace",
		"event.duration",
		// testcase is different for both agent and otel
		"testcase",
		"metadata.version",
	)

	agentDoc = agentDoc.Flatten()
	otelDoc = otelDoc.Flatten()

	// system cpu metrics differ between runs
	StripNondeterminism(agentDoc, "cpu")
	StripNondeterminism(otelDoc, "cpu")

	AssertMapstrKeysEqual(t, agentDoc, otelDoc, []string{}, "expected documents keys to be equal for cpu metricset")
	AssertMapsEqual(t, agentDoc, otelDoc, ignoredFields, "expected documents to be equal for cpu metricset")

}

// parseFirstJSONLine returns the first non-empty JSON object from data, or nil
// if no valid JSON line is found.
func parseFirstJSONLine(data []byte) mapstr.M {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var m mapstr.M
		if err := json.Unmarshal(line, &m); err != nil {
			return nil
		}
		return m
	}
	return nil
}

// oauth2TokenMockServer is a client-credentials token endpoint used by
// TestSystemMetricsWithKafkaOutput. It returns an unsecured JWT that the
// Kafka test broker's OAUTHBEARER unsecured validator will accept.
type oauth2TokenMockServer struct {
	URL          string
	server       *httptest.Server
	mu           sync.Mutex
	requestCount int64
	clientID     string
	clientSecret string
}

func newOAuth2TokenMockServer(t *testing.T, clientID, clientSecret string) *oauth2TokenMockServer {
	t.Helper()
	mock := &oauth2TokenMockServer{
		clientID:     clientID,
		clientSecret: clientSecret,
	}

	mock.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mock.mu.Lock()
		mock.requestCount++
		mock.mu.Unlock()

		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		user, pass, ok := r.BasicAuth()
		if !ok {
			user = r.Form.Get("client_id")
			pass = r.Form.Get("client_secret")
		}
		if user != mock.clientID || pass != mock.clientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		if r.Form.Get("grant_type") != "client_credentials" {
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": unsecuredJWT("beats", time.Hour),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	mock.URL = mock.server.URL
	t.Cleanup(mock.server.Close)

	return mock
}

func (m *oauth2TokenMockServer) RequestCount() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requestCount
}

// unsecuredJWT builds an alg=none JWT that Kafka's OAUTHBEARER unsecured
// validator accepts. The empty signature segment (trailing ".") is required.
func unsecuredJWT(sub string, ttl time.Duration) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"sub": sub,
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
	})
	if err != nil {
		return ""
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}
