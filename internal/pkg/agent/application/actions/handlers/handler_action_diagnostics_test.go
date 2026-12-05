// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"testing"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elastic/beats/v7/pkg/logp/logptest"
	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	"github.com/elastic/elastic-agent/internal/pkg/core/monitoring/config"
	"github.com/elastic/elastic-agent/internal/pkg/diagnostics"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/internal/pkg/otel/extension/elasticdiagnostics/diagnosticstest"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/pkg/control/v2/cproto"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

var defaultRateLimit config.Limit = config.Limit{
	Interval: 1 * time.Millisecond,
	Burst:    10,
}

var hook1 diagnostics.Hook = diagnostics.Hook{
	Name:        "hook1",
	Filename:    "hook1.yaml",
	ContentType: "application/yaml",
	Hook: func(ctx context.Context) []byte {
		return []byte(`hook: 1`)
	},
}

var globalHooksNameAndFiles map[string]string

func init() {
	globalHooksNameAndFiles = map[string]string{}
	for _, gh := range diagnostics.GlobalHooks() {
		globalHooksNameAndFiles[gh.Name] = gh.Filename
	}
}

var (
	mockInputUnit      = component.Unit{ID: "UnitID", Type: client.UnitTypeInput}
	mockUnitDiagnostic = runtime.ComponentUnitDiagnostic{
		Component: component.Component{
			ID:    "ComponentID",
			Units: []component.Unit{mockInputUnit},
		},
		Unit: mockInputUnit,
		Results: []*proto.ActionDiagnosticUnitResult{
			{
				Name:        "mock unit diagnostic result",
				Filename:    "mock_unit_diag_file.yaml",
				ContentType: "application/yaml",
				Content:     []byte("hello: there"),
			},
		},
	}
	mockComponentDiagnostic = runtime.ComponentDiagnostic{
		Component: component.Component{
			ID:    "ComponentID",
			Units: []component.Unit{mockInputUnit},
		},
		Results: []*proto.ActionDiagnosticUnitResult{
			{
				Name:        "mock component diagnostic result",
				Filename:    "mock_component_diag_file.yaml",
				ContentType: "application/yaml",
				Content:     []byte("hello: component"),
			},
		},
	}
)

func TestDiagnosticHandlerHappyPathWithLogs(t *testing.T) {
	tempAgentRoot := t.TempDir()
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger, observedLogs := logptest.NewTestingLoggerWithObserver(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{hook1})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{mockUnitDiagnostic})
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentDiagnostic{}, nil)

	mockAcker := acker.NewMockAcker(t)
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.NoError(t, a.(*fleetapi.ActionDiagnostics).Err)
		return nil
	})
	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	mockUploader.EXPECT().UploadDiagnostics(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("upload-id", nil)

	diagAction := &fleetapi.ActionDiagnostics{}

	handler.collectDiag(context.Background(), diagAction, mockAcker)

	assert.Len(t, observedLogs.FilterLevelExact(zapcore.ErrorLevel).All(), 0)
	// need 2 logs for each coordinator hook (start and end)
	assert.Lenf(
		t,
		observedLogs.FilterLevelExact(zapcore.DebugLevel).
			FilterField(zapcore.Field{Key: "hook", Type: zapcore.StringType, String: hook1.Name}).
			FilterField(zapcore.Field{Key: "filename", Type: zapcore.StringType, String: hook1.Filename}).
			All(),
		2,
		"couldn't find start/end logs for hook %q file %q", hook1.Name, hook1.Filename)
	assert.Lenf(
		t,
		observedLogs.FilterLevelExact(zapcore.DebugLevel).
			FilterField(zapcore.Field{Key: "hook", Type: zapcore.StringType, String: hook1.Name}).
			FilterField(zapcore.Field{Key: "filename", Type: zapcore.StringType, String: hook1.Filename}).
			FilterFieldKey("elapsed").
			All(),
		1,
		"couldn't find end log with elapsed time for hook %q file %q", hook1.Name, hook1.Filename)

	// need 2 logs also for each global hook
	for n, f := range globalHooksNameAndFiles {
		assert.Lenf(t,
			observedLogs.FilterLevelExact(zapcore.DebugLevel).
				FilterField(zapcore.Field{Key: "hook", Type: zapcore.StringType, String: n}).
				FilterField(zapcore.Field{Key: "filename", Type: zapcore.StringType, String: f}).
				All(),
			2,
			"couldn't find start/end logs for global hook %q file %q", n, f)
		assert.Lenf(
			t,
			observedLogs.FilterLevelExact(zapcore.DebugLevel).
				FilterField(zapcore.Field{Key: "hook", Type: zapcore.StringType, String: n}).
				FilterField(zapcore.Field{Key: "filename", Type: zapcore.StringType, String: f}).
				FilterFieldKey("elapsed").
				All(),
			1,
			"couldn't find end log with elapsed time for hook %q file %q", n, f)
	}

	// need a final log with the action and  total elapsed time
	assert.Lenf(t,
		observedLogs.FilterLevelExact(zapcore.DebugLevel).
			FilterField(zapcore.Field{Key: "action", Type: zapcore.StringerType, Interface: diagAction}).
			FilterFieldKey("elapsed").All(),
		1,
		"couldn't find final log for action that includes the elapsed time")

	// this is also checked in the Ack() mock call
	assert.NoError(t, diagAction.Err)
}

func TestDiagnosticHandlerUploaderErrorWithLogs(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger, observedLogs := logptest.NewTestingLoggerWithObserver(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{})
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentDiagnostic{}, nil)

	// this error will be returbned by the uploader
	uploaderError := errors.New("upload went wrong!")
	mockUploader.EXPECT().UploadDiagnostics(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("", uploaderError)

	mockAcker := acker.NewMockAcker(t)
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		// verify that we are acking the action with the correct error set
		assert.ErrorIs(t, a.(*fleetapi.ActionDiagnostics).Err, uploaderError)
		return nil
	})
	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	diagAction := &fleetapi.ActionDiagnostics{}
	handler.collectDiag(context.Background(), diagAction, mockAcker)

	// assert that we logged an ERROR log that includes the error from uploader and the action
	assert.Len(t,
		observedLogs.FilterLevelExact(zapcore.ErrorLevel).
			FilterField(zapcore.Field{Key: "error.message", Type: zapcore.ErrorType, Interface: uploaderError}).
			FilterField(zapcore.Field{Key: "action", Type: zapcore.StringerType, Interface: diagAction}).
			All(),
		1)
	// we could assert the logs for the hooks, but those will be the same as the happy path, so for brevity we won't
}

func TestDiagnosticHandlerZipArchiveErrorWithLogs(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	// 'data' is a file, not a directory, so the zip process always returns an error.
	// A missing directory is not enough: paths.TempDir() creates it on its first call in the process.
	require.NoError(t, os.WriteFile(path.Join(tempAgentRoot, "data"), nil, 0600))

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger, observedLogs := logptest.NewTestingLoggerWithObserver(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{})
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentDiagnostic{}, nil)

	mockAcker := acker.NewMockAcker(t)
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.Error(t, a.(*fleetapi.ActionDiagnostics).Err)
		return nil
	})
	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	diagAction := &fleetapi.ActionDiagnostics{}
	handler.collectDiag(context.Background(), diagAction, mockAcker)

	// assert that we logged an ERROR log that includes the error from the zip compression and the action
	assert.Len(t,
		observedLogs.FilterLevelExact(zapcore.ErrorLevel).
			FilterFieldKey("error.message").
			FilterField(zapcore.Field{Key: "action", Type: zapcore.StringerType, Interface: diagAction}).
			All(),
		1)
	// we could assert the logs for the hooks, but those will be the same as the happy path, so for brevity we won't
}

func TestDiagnosticHandlerAckErrorWithLogs(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger, observedLogs := logptest.NewTestingLoggerWithObserver(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{})
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentDiagnostic{}, nil)

	mockAcker := acker.NewMockAcker(t)
	ackError := errors.New("acking went wrong")
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.NoError(t, a.(*fleetapi.ActionDiagnostics).Err)
		return ackError
	})
	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	mockUploader.EXPECT().UploadDiagnostics(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("upload-id", nil)

	diagAction := &fleetapi.ActionDiagnostics{}
	handler.collectDiag(context.Background(), diagAction, mockAcker)

	// assert that we logged an ERROR log that includes the error from acker and the action
	assert.Len(t,
		observedLogs.FilterLevelExact(zapcore.ErrorLevel).
			FilterField(zapcore.Field{Key: "error.message", Type: zapcore.ErrorType, Interface: ackError}).
			FilterField(zapcore.Field{Key: "action", Type: zapcore.StringerType, Interface: diagAction}).
			All(),
		1)
	// we could assert the logs for the hooks, but those will be the same as the happy path, so for brevity we won't
}

func TestDiagnosticHandlerCommitErrorWithLogs(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger, observedLogs := logptest.NewTestingLoggerWithObserver(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{})
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentDiagnostic{}, nil)

	mockAcker := acker.NewMockAcker(t)
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.NoError(t, a.(*fleetapi.ActionDiagnostics).Err)
		return nil
	})

	commitError := errors.New("commit went wrong")
	mockAcker.EXPECT().Commit(mock.Anything).Return(commitError)

	mockUploader.EXPECT().UploadDiagnostics(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("upload-id", nil)

	diagAction := &fleetapi.ActionDiagnostics{}
	handler.collectDiag(context.Background(), diagAction, mockAcker)

	// assert that we logged an ERROR log that includes the error from acker and the action
	assert.Len(t,
		observedLogs.FilterLevelExact(zapcore.ErrorLevel).
			FilterField(zapcore.Field{Key: "error.message", Type: zapcore.ErrorType, Interface: commitError}).
			FilterField(zapcore.Field{Key: "action", Type: zapcore.StringerType, Interface: diagAction}).
			All(),
		1)
	// we could assert the logs for the hooks, but those will be the same as the happy path, so for brevity we won't
}

func TestDiagnosticHandlerContexteExpiredErrorWithLogs(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger, observedLogs := logptest.NewTestingLoggerWithObserver(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{})

	mockAcker := acker.NewMockAcker(t)
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.ErrorIs(t, a.(*fleetapi.ActionDiagnostics).Err, context.Canceled)
		return nil
	})

	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	diagAction := &fleetapi.ActionDiagnostics{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	handler.collectDiag(ctx, diagAction, mockAcker)

	// assert that we logged an ERROR log that includes the error from running the hooks with an expired context and the action
	assert.Len(t,
		observedLogs.FilterLevelExact(zapcore.ErrorLevel).
			FilterField(zapcore.Field{Key: "error.message", Type: zapcore.ErrorType, Interface: context.Canceled}).
			FilterField(zapcore.Field{Key: "action", Type: zapcore.StringerType, Interface: diagAction}).
			All(),
		1)
	// we could assert the logs for the hooks, but those will be the same as the happy path, so for brevity we won't
}

func TestDiagnosticHandlerWithCPUProfile(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)

	// make a flag to check if a CPU profile is collected.
	cpuCalled := false
	getCPUDiag = func(_ context.Context, _ time.Duration) ([]byte, error) {
		cpuCalled = true
		return []byte(`hello, world!`), nil
	}

	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockUploader := NewMockUploader(t)
	testLogger := logptest.NewTestingLogger(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)

	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{hook1})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{mockUnitDiagnostic})

	// only match if CPU metrics are requested.
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.MatchedBy(func(additionalMetrics []cproto.AdditionalDiagnosticRequest) bool {
		for _, metric := range additionalMetrics {
			if metric == cproto.AdditionalDiagnosticRequest_CPU {
				return true
			}
		}
		return false
	})).Return([]runtime.ComponentDiagnostic{}, nil)

	mockAcker := acker.NewMockAcker(t)
	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.NoError(t, a.(*fleetapi.ActionDiagnostics).Err)
		return nil
	})
	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	mockUploader.EXPECT().UploadDiagnostics(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return("upload-id", nil)

	diagAction := &fleetapi.ActionDiagnostics{
		Data: fleetapi.ActionDiagnosticsData{AdditionalMetrics: []string{"CPU"}},
	}
	handler.collectDiag(context.Background(), diagAction, mockAcker)

	// Check that CPU profile was collected and passed to PerformComponentDiagnostics
	assert.True(t, cpuCalled, "CPU profile collector was not called.")
	mockDiagProvider.AssertExpectations(t)
}

func TestDiagnosticsHandlerWithEDOT(t *testing.T) {
	tempAgentRoot := t.TempDir()
	pathstest.SetTop(t, tempAgentRoot)
	err := os.MkdirAll(path.Join(tempAgentRoot, "data"), 0755)
	require.NoError(t, err)
	called := false
	s := diagnosticstest.NewMockServer(t, paths.DiagnosticsExtensionSocket(), &called, nil)
	defer func() {
		require.NoError(t, s.Shutdown(context.Background()))
	}()
	mockDiagProvider := newMockDiagnosticsProvider(t)
	mockDiagProvider.EXPECT().DiagnosticHooks().Return([]diagnostics.Hook{hook1})
	mockDiagProvider.EXPECT().PerformDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentUnitDiagnostic{mockUnitDiagnostic})
	mockDiagProvider.EXPECT().PerformComponentDiagnostics(mock.Anything, mock.Anything).Return([]runtime.ComponentDiagnostic{mockComponentDiagnostic}, nil)

	mockAcker := acker.NewMockAcker(t)

	mockAcker.EXPECT().Ack(mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, a fleetapi.Action) error {
		require.IsType(t, new(fleetapi.ActionDiagnostics), a)
		assert.NoError(t, a.(*fleetapi.ActionDiagnostics).Err)
		return nil
	})
	mockAcker.EXPECT().Commit(mock.Anything).Return(nil)

	mockUploader := NewMockUploader(t)
	mockUploader.EXPECT().UploadDiagnostics(mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, s1, s2 string, i int64, r io.Reader) (string, error) {
		expectedContent := map[string][]byte{
			"components/ComponentID/mock_component_diag_file.yaml":   []byte("hello: component\n"),
			"components/ComponentID/UnitID/mock_unit_diag_file.yaml": []byte("hello: there\n"),
			"mock_global.txt": []byte("This is a mock global diagnostic content"),
		}
		verifyZip(t, r, expectedContent)
		return "upload-id", nil
	})

	testLogger := logptest.NewTestingLogger(t, "diagnostic-handler-test")
	handler := NewDiagnostics(testLogger, tempAgentRoot, mockDiagProvider, defaultRateLimit, mockUploader)
	handler.collectDiag(t.Context(), &fleetapi.ActionDiagnostics{}, mockAcker)
	require.True(t, called, "expected the mock diagnostics server to be called")
}

func verifyZip(t *testing.T, reader io.Reader, expectedContent map[string][]byte) {
	// Read all from io.Reader into a buffer
	buf, err := io.ReadAll(reader)
	require.NoErrorf(t, err, "failed to read the buffer: %v", err)

	// Create a zip reader from the buffer
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	require.NoErrorf(t, err, "got error while creating reader: %v", err)

	foundContent := map[string][]byte{}
	for _, f := range zr.File {
		if _, ok := expectedContent[f.Name]; ok {
			rc, err := f.Open()
			require.NoErrorf(t, err, "failed to open the zip file at %v: %v", f.Name, err)
			defer rc.Close()
			content, err := io.ReadAll(rc)
			require.NoErrorf(t, err, "failed to read the zip file at %v: %v", f.Name, err)
			foundContent[f.Name] = content
		}
	}
	require.Equal(t, expectedContent, foundContent)
}
