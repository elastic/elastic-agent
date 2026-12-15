// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package manager

import (
	"encoding/json"
	"net/http"
	"runtime"
	"testing"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"

	otelcomponent "go.opentelemetry.io/collector/component"
	"go.uber.org/zap/zapcore"

	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/otel/extension/elasticdiagnostics"
	"github.com/elastic/elastic-agent/internal/pkg/otel/translate"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/otel/extension/elasticdiagnostics/diagnosticstest"

	componentruntime "github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/ipc"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/pkg/component"
)

func TestPerformComponentDiagnostics(t *testing.T) {
	setTemporaryAgentPath(t)
	logger, _ := loggertest.New("test")
	compID := "filebeat-comp-1"

	filebeatComp := testComponent(compID)
	filebeatComp.InputSpec.Spec.Command.Args = []string{"filebeat"}

	otherComp := testComponent("other-comp")
	otherComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{filebeatComp, otherComp},
	}

	expectedDiags := []componentruntime.ComponentDiagnostic{
		{Component: filebeatComp},
		{Component: otherComp},
	}

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.Len(t, diags, len(expectedDiags))
	for i, d := range diags {
		assert.Equal(t, expectedDiags[i].Component.ID, d.Component.ID)
		assert.Nil(t, d.Err)
		assert.Empty(t, d.Results)
	}
}

func TestPerformDiagnostics(t *testing.T) {
	logger, _ := loggertest.New("test")
	compID := "filebeat-comp-1"

	filebeatComp := testComponent(compID)
	filebeatComp.InputSpec.Spec.Command.Args = []string{"filebeat"}

	otherComp := testComponent("other-comp")
	otherComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{filebeatComp, otherComp},
	}

	t.Run("diagnose all units when no request is provided", func(t *testing.T) {
		expectedDiags := []componentruntime.ComponentUnitDiagnostic{
			{
				Component: filebeatComp,
				Unit:      filebeatComp.Units[0],
			},
			{
				Component: filebeatComp,
				Unit:      filebeatComp.Units[1],
			},
			{
				Component: otherComp,
				Unit:      otherComp.Units[0],
			},
			{
				Component: otherComp,
				Unit:      otherComp.Units[1],
			},
		}
		diags := m.PerformDiagnostics(t.Context())
		assert.Equal(t, expectedDiags, diags)
	})

	t.Run("diagnose specific unit", func(t *testing.T) {
		req := componentruntime.ComponentUnitDiagnosticRequest{
			Component: filebeatComp,
			Unit:      filebeatComp.Units[0],
		}
		expectedDiags := []componentruntime.ComponentUnitDiagnostic{
			{
				Component: filebeatComp,
				Unit:      filebeatComp.Units[0],
			},
		}
		diags := m.PerformDiagnostics(t.Context(), req)
		assert.Equal(t, expectedDiags, diags)
	})
}

func TestBeatMetrics(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	logger, obs := loggertest.New("test")

	filebeatComp := testComponent("filebeat-comp-1")
	filebeatComp.InputSpec.Spec.Command.Args = []string{"filebeat"}

	// The receiver name format must match what EDOT registers, otherwise the comp.ID extraction
	// in production would not find this result.
	receiverName := translate.GetReceiverID(otelcomponent.MustNewType("filebeatreceiver"), filebeatComp.ID+"/stream-1").String()

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{filebeatComp},
	}
	expectedMetricData, err := json.MarshalIndent(map[string]any{"test": "test"}, "", "  ")
	require.NoError(t, err)

	expectedResponse := elasticdiagnostics.Response{
		ComponentDiagnostics: []*proto.ActionDiagnosticUnitResult{
			{
				Name:        receiverName,
				Filename:    "beat_metrics.json",
				ContentType: "application/json",
				Description: "Metrics from the default monitoring namespace and expvar.",
				Content:     expectedMetricData,
			},
			{
				Name:        receiverName,
				Filename:    "input_metrics.json",
				ContentType: "application/json",
				Description: "Metrics from active inputs.",
				Content:     expectedMetricData,
			},
		},
	}

	called := false
	server := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, &expectedResponse)
	t.Cleanup(func() {
		cErr := server.Close()
		assert.NoError(t, cErr)
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	assert.Len(t, obs.All(), 0)
	require.Len(t, diags, 1)
	require.True(t, called)

	compDiag := diags[0]
	assert.Equal(t, filebeatComp, compDiag.Component)
	require.Nil(t, compDiag.Err)
	require.Len(t, compDiag.Results, 2)

	t.Run("stats beat metrics", func(t *testing.T) {
		beatMetrics := compDiag.Results[0]
		assert.Equal(t, receiverName, beatMetrics.Name)
		assert.Equal(t, "Metrics from the default monitoring namespace and expvar.", beatMetrics.Description)
		assert.Equal(t, "stream-1/beat_metrics.json", beatMetrics.Filename)
		assert.Equal(t, "application/json", beatMetrics.ContentType)
		assert.Equal(t, expectedMetricData, beatMetrics.Content)
	})

	t.Run("input beat metrics", func(t *testing.T) {
		inputMetrics := compDiag.Results[1]
		assert.Equal(t, receiverName, inputMetrics.Name)
		assert.Equal(t, "Metrics from active inputs.", inputMetrics.Description)
		assert.Equal(t, "stream-1/input_metrics.json", inputMetrics.Filename)
		assert.Equal(t, "application/json", inputMetrics.ContentType)
		assert.Equal(t, expectedMetricData, inputMetrics.Content)
	})
}

func TestBeatMetricsComponentIDContainingSlash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	logger, _ := loggertest.New("test")

	systemComp := testComponent("system/metrics-default")
	systemComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}
	httpComp := testComponent("http/metrics-monitoring")
	httpComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}

	receiverType := otelcomponent.MustNewType("metricbeatreceiver")
	systemReceiver := translate.GetReceiverID(receiverType, systemComp.ID+"/system/metrics-system.cpu-policy-id").String()
	httpReceiver := translate.GetReceiverID(receiverType, httpComp.ID+"/metrics-monitoring-agent").String()
	metricData := []byte(`{"test":"test"}`)

	expectedResponse := elasticdiagnostics.Response{
		ComponentDiagnostics: []*proto.ActionDiagnosticUnitResult{
			{Name: systemReceiver, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricData},
			{Name: httpReceiver, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricData},
		},
	}

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{systemComp, httpComp},
	}

	called := false
	server := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, &expectedResponse)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, called)
	require.Len(t, diags, 2)

	resultsByComp := make(map[string][]string)
	filenamesByComp := make(map[string][]string)
	for _, d := range diags {
		for _, result := range d.Results {
			resultsByComp[d.Component.ID] = append(resultsByComp[d.Component.ID], result.Name)
			filenamesByComp[d.Component.ID] = append(filenamesByComp[d.Component.ID], result.Filename)
		}
	}

	assert.Equal(t, []string{systemReceiver}, resultsByComp[systemComp.ID])
	assert.Equal(t, []string{httpReceiver}, resultsByComp[httpComp.ID])
	assert.Equal(t, []string{"system-metrics-system.cpu-policy-id/beat_metrics.json"}, filenamesByComp[systemComp.ID])
	assert.Equal(t, []string{"metrics-monitoring-agent/beat_metrics.json"}, filenamesByComp[httpComp.ID])
}

func TestBeatMetricsAmbiguousComponentIDsPreserveResults(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	logger, obs := loggertest.New("test")

	parentComp := testComponent("foo")
	parentComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}
	nestedComp := testComponent("foo/bar")
	nestedComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}

	receiverName := translate.GetReceiverID(otelcomponent.MustNewType("metricbeatreceiver"), "foo/bar/baz").String()
	expectedResponse := elasticdiagnostics.Response{
		ComponentDiagnostics: []*proto.ActionDiagnosticUnitResult{
			{Name: receiverName, Filename: "beat_metrics.json", ContentType: "application/json", Content: []byte(`{}`)},
		},
	}
	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{parentComp, nestedComp},
	}

	called := false
	server := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, &expectedResponse)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, called)
	require.Len(t, diags, 2)
	filenamesByComp := make(map[string]string)
	for _, diag := range diags {
		require.Len(t, diag.Results, 1)
		assert.Equal(t, receiverName, diag.Results[0].Name)
		filenamesByComp[diag.Component.ID] = diag.Results[0].Filename
	}
	assert.Equal(t, "bar-baz/beat_metrics.json", filenamesByComp[parentComp.ID])
	assert.Equal(t, "baz/beat_metrics.json", filenamesByComp[nestedComp.ID])
	assert.NotEmpty(t, obs.FilterLevelExact(zapcore.WarnLevel).FilterMessageSnippet("associated with multiple components").All())
}

func TestDiagnosticComponentIDsFromNameMatchesReceiverType(t *testing.T) {
	shortFilebeatComp := testComponent("foo")
	nestedMetricbeatComp := testComponent("foo/bar")
	nestedMetricbeatComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}

	receiverName := translate.GetReceiverID(otelcomponent.MustNewType("metricbeatreceiver"), "foo/bar/baz").String()
	componentIDs := diagnosticComponentIDsFromName(receiverName, []component.Component{shortFilebeatComp, nestedMetricbeatComp})

	assert.Equal(t, []string{nestedMetricbeatComp.ID}, componentIDs)
}

// TestBeatMetricsPrefixOverlap guards that each EDOT result is assigned to exactly one component.
// When one component ID is a prefix of another (e.g. "filebeat" and "filebeat-2"), the prefix
// component must not receive the result of the longer one.
func TestBeatMetricsPrefixOverlap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	logger, _ := loggertest.New("test")

	shortComp := testComponent("filebeat")
	shortComp.InputSpec.Spec.Command.Args = []string{"filebeat"}
	longComp := testComponent("filebeat-2")
	longComp.InputSpec.Spec.Command.Args = []string{"filebeat"}

	shortReceiver := translate.GetReceiverID(otelcomponent.MustNewType("filebeatreceiver"), shortComp.ID+"/stream-1").String()
	longReceiver := translate.GetReceiverID(otelcomponent.MustNewType("filebeatreceiver"), longComp.ID+"/stream-1").String()

	metricData, err := json.MarshalIndent(map[string]any{"test": "test"}, "", "  ")
	require.NoError(t, err)

	expectedResponse := elasticdiagnostics.Response{
		ComponentDiagnostics: []*proto.ActionDiagnosticUnitResult{
			{Name: shortReceiver, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricData},
			{Name: longReceiver, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricData},
		},
	}

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{shortComp, longComp},
	}

	called := false
	server := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, &expectedResponse)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, called)
	require.Len(t, diags, 2)

	// find results by component ID to avoid order dependence
	resultsByComp := make(map[string][]string)
	for _, d := range diags {
		for _, r := range d.Results {
			resultsByComp[d.Component.ID] = append(resultsByComp[d.Component.ID], r.Name)
		}
	}

	assert.Equal(t, []string{shortReceiver}, resultsByComp[shortComp.ID], "short comp must get only its own result")
	assert.Equal(t, []string{longReceiver}, resultsByComp[longComp.ID], "long comp must get only its own result")
}

// TestBeatMetricsMultipleStreamsSameComponent verifies that two receivers for the
// same component keep distinct filenames so the diagnostics zip does not overwrite
// one with the other. See https://github.com/elastic/elastic-agent/issues/16287.
func TestBeatMetricsMultipleStreamsSameComponent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	logger, _ := loggertest.New("test")

	filebeatComp := testComponent("filestream-default")
	filebeatComp.InputSpec.Spec.Command.Args = []string{"filebeat"}

	streamA := translate.GetReceiverID(otelcomponent.MustNewType("filebeatreceiver"), filebeatComp.ID+"/stream-a").String()
	streamB := translate.GetReceiverID(otelcomponent.MustNewType("filebeatreceiver"), filebeatComp.ID+"/stream-b").String()

	metricA, err := json.MarshalIndent(map[string]any{"stream": "a"}, "", "  ")
	require.NoError(t, err)
	metricB, err := json.MarshalIndent(map[string]any{"stream": "b"}, "", "  ")
	require.NoError(t, err)

	expectedResponse := elasticdiagnostics.Response{
		ComponentDiagnostics: []*proto.ActionDiagnosticUnitResult{
			{Name: streamA, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricA},
			{Name: streamA, Filename: "input_metrics.json", ContentType: "application/json", Content: metricA},
			{Name: streamB, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricB},
			{Name: streamB, Filename: "input_metrics.json", ContentType: "application/json", Content: metricB},
		},
	}

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{filebeatComp},
	}

	called := false
	server := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, &expectedResponse)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, called)
	require.Len(t, diags, 1)
	require.Len(t, diags[0].Results, 4)

	filenames := make([]string, 0, len(diags[0].Results))
	contentByFilename := make(map[string][]byte)
	for _, r := range diags[0].Results {
		filenames = append(filenames, r.Filename)
		contentByFilename[r.Filename] = r.Content
	}
	assert.ElementsMatch(t, []string{
		"stream-a/beat_metrics.json",
		"stream-a/input_metrics.json",
		"stream-b/beat_metrics.json",
		"stream-b/input_metrics.json",
	}, filenames)
	assert.Equal(t, metricA, contentByFilename["stream-a/beat_metrics.json"])
	assert.Equal(t, metricB, contentByFilename["stream-b/beat_metrics.json"])
}

// TestBeatMetricsSingleReceiver verifies that a single_receiver component
// (osquerybeat) keeps diagnostics at the component directory, without a stream subfolder.
func TestBeatMetricsSingleReceiver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	logger, _ := loggertest.New("test")

	osqueryComp := testComponent("osquery-default")
	osqueryComp.InputType = "osquery"
	osqueryComp.InputSpec.Spec.Command.Args = []string{"osquerybeat"}
	osqueryComp.InputSpec.Spec.SingleReceiver = true

	receiverName := translate.GetReceiverID(otelcomponent.MustNewType("osquerybeatreceiver"), osqueryComp.ID+"/"+translate.SingleReceiverStreamID).String()

	metricData, err := json.MarshalIndent(map[string]any{"test": "test"}, "", "  ")
	require.NoError(t, err)

	expectedResponse := elasticdiagnostics.Response{
		ComponentDiagnostics: []*proto.ActionDiagnosticUnitResult{
			{Name: receiverName, Filename: "beat_metrics.json", ContentType: "application/json", Content: metricData},
			{Name: receiverName, Filename: "input_metrics.json", ContentType: "application/json", Content: metricData},
		},
	}

	m := &OTelManager{
		managerLogger: logger,
		components:    []component.Component{osqueryComp},
	}

	called := false
	server := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, &expectedResponse)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.True(t, called)
	require.Len(t, diags, 1)
	require.Len(t, diags[0].Results, 2)

	filenames := make([]string, 0, len(diags[0].Results))
	for _, r := range diags[0].Results {
		filenames = append(filenames, r.Filename)
	}
	assert.ElementsMatch(t, []string{"beat_metrics.json", "input_metrics.json"}, filenames)
}

func TestStreamPrefixedDiagnostic(t *testing.T) {
	res := &proto.ActionDiagnosticUnitResult{
		Name:        "filebeatreceiver/_agent-component/filestream-default/stream-a",
		Filename:    "beat_metrics.json",
		Description: "metrics",
		ContentType: "application/json",
		Content:     []byte(`{}`),
	}

	t.Run("empty stream id is unchanged", func(t *testing.T) {
		got := streamPrefixedDiagnostic(res, "")
		assert.Same(t, res, got)
		assert.Equal(t, "beat_metrics.json", got.Filename)
	})

	t.Run("prefixes stream id", func(t *testing.T) {
		got := streamPrefixedDiagnostic(res, "stream-a")
		assert.NotSame(t, res, got)
		assert.Equal(t, "stream-a/beat_metrics.json", got.Filename)
		assert.Equal(t, "beat_metrics.json", res.Filename)
	})

	t.Run("replaces slashes in stream id", func(t *testing.T) {
		got := streamPrefixedDiagnostic(res, "system/cpu")
		assert.Equal(t, "system-cpu/beat_metrics.json", got.Filename)
	})

	t.Run("single_receiver placeholder is not prefixed", func(t *testing.T) {
		got := streamPrefixedDiagnostic(res, translate.SingleReceiverStreamID)
		assert.Same(t, res, got)
		assert.Equal(t, "beat_metrics.json", got.Filename)
	})
}

func TestStreamIDForComponent(t *testing.T) {
	name := translate.GetReceiverID(otelcomponent.MustNewType("metricbeatreceiver"), "system/metrics-default/system/metrics-system.cpu").String()
	assert.Equal(t, "system/metrics-system.cpu", streamIDForComponent(name, "system/metrics-default"))
	assert.Equal(t, "", streamIDForComponent(name, "system/metrics-default/system/metrics-system.cpu"))
	assert.Equal(t, "", streamIDForComponent("not-a-receiver", "system/metrics-default"))
}

func TestDiagnosticsMatchEncodedComponentID(t *testing.T) {
	comp := testComponent("filestream-my output")
	name := "filebeatreceiver/_agent-component/filestream-my%20output/input-test-1"
	assert.Equal(t, []string{comp.ID}, diagnosticComponentIDsFromName(name, []component.Component{comp}))
	assert.Equal(t, "input-test-1", streamIDForComponent(name, comp.ID))
}

// TestPerformComponentDiagnosticsUnexpectedError verifies that when EDOT returns an error other than
// "not running" (ENOENT/ECONNREFUSED), the error is recorded on each component and the call itself
// still returns nil so the rest of the diagnostics archive is produced.
func TestPerformComponentDiagnosticsUnexpectedError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skip test on Windows.",
			"It's technically cumbersome to set up an npipe http server.",
			"And it doesn't have anything to do with the code paths being tested.",
		)
	}
	setTemporaryAgentPath(t)
	managerLogger, obs := loggertest.New("test")

	filebeatComp := testComponent("filebeat-comp-1")
	filebeatComp.InputSpec.Spec.Command.Args = []string{"filebeat"}
	otherComp := testComponent("other-comp")
	otherComp.InputSpec.Spec.Command.Args = []string{"metricbeat"}

	m := &OTelManager{
		managerLogger: managerLogger,
		components:    []component.Component{filebeatComp, otherComp},
	}

	// A reachable socket that returns a non-JSON body makes PerformDiagnosticsExt fail while
	// unmarshalling. That error is neither ENOENT nor ECONNREFUSED, so it hits the unexpected path.
	mux := http.NewServeMux()
	mux.HandleFunc("/diagnostics", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	})
	l, err := ipc.CreateListener(managerLogger, paths.DiagnosticsExtensionSocket())
	require.NoError(t, err)
	server := &http.Server{Handler: mux} //nolint:gosec // This is a test
	go func() {
		assert.ErrorIs(t, server.Serve(l), http.ErrServerClosed)
	}()
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
	})

	diags, err := m.PerformComponentDiagnostics(t.Context(), nil)
	require.NoError(t, err)
	require.Len(t, diags, 2)
	for _, d := range diags {
		assert.Error(t, d.Err)
		assert.Empty(t, d.Results)
	}

	assert.NotEmpty(t, obs.FilterLevelExact(zapcore.WarnLevel).FilterMessageSnippet("failed to fetch diagnostics from collector").All(), "unexpected error should be logged at warn level")
}

func setTemporaryAgentPath(t *testing.T) {
	tempTopPath := t.TempDir()
	pathstest.SetTop(t, tempTopPath)
}
