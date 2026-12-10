// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	otelComponent "go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componentstatus"
	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v2"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/beats/v7/pkg/logp/logptest"
	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	componentmonitoring "github.com/elastic/elastic-agent/internal/pkg/agent/application/monitoring/component"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
<<<<<<< HEAD
=======
	internalConfig "github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/core/monitoring/config"
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
	"github.com/elastic/elastic-agent/internal/pkg/otel/translate"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/version"

	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
)

var (
	testConfig = map[string]interface{}{
		"receivers": map[string]interface{}{
			"nop": map[string]interface{}{},
		},
		"processors": map[string]interface{}{
			"batch": map[string]interface{}{},
		},
		"exporters": map[string]interface{}{
			"nop": map[string]interface{}{},
		},
		"service": map[string]interface{}{
			"telemetry": map[string]interface{}{
				"metrics": map[string]interface{}{
					"level":   "none",
					"readers": []any{},
				},
				"logs": map[string]interface{}{
					"level": "info",
				},
			},
			"pipelines": map[string]interface{}{
				"traces": map[string]interface{}{
					"receivers":  []string{"nop"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
				"metrics": map[string]interface{}{
					"receivers":  []string{"nop"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
				"logs": map[string]interface{}{
					"receivers":  []string{"nop"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
			},
		},
	}
)

type testExecution struct {
	mtx    sync.Mutex
	exec   collectorExecution
	handle collectorHandle
}

func (e *testExecution) startCollector(ctx context.Context, baseLogger *logger.Logger, logger *logger.Logger, cfg *confmap.Conf, errCh chan error, statusCh chan *status.AggregateStatus, forceFetchStatusCh chan struct{}) (collectorHandle, error) {
	e.mtx.Lock()
	defer e.mtx.Unlock()

	var err error
	e.handle, err = e.exec.startCollector(ctx, baseLogger, logger, cfg, errCh, statusCh, forceFetchStatusCh)
	return e.handle, err
}

func (e *testExecution) getProcessHandle() collectorHandle {
	e.mtx.Lock()
	defer e.mtx.Unlock()

	return e.handle
}

var _ collectorExecution = &mockExecution{}

type mockExecution struct {
<<<<<<< HEAD
	errCh            chan error
	statusCh         chan *status.AggregateStatus
	cfg              *confmap.Conf
	collectorStarted chan struct{}
=======
	forceFetchStatus    <-chan struct{}
	errCh               chan error
	statusCh            chan *status.AggregateStatus
	cfg                 *confmap.Conf
	collectorStarted    chan struct{}
	collectorStartCount int
	configUpdated       chan struct{}
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
}

func (e *mockExecution) startCollector(
	ctx context.Context,
	_ *logger.Logger,
	_ *logger.Logger,
	cfg *confmap.Conf,
	errCh chan error,
	statusCh chan *status.AggregateStatus,
	forceFetchStatus chan struct{},
) (collectorHandle, error) {
	e.forceFetchStatus = forceFetchStatus
	e.errCh = errCh
	e.statusCh = statusCh
	e.cfg = cfg
	stopCh := make(chan struct{})
	collectorCtx, collectorCancel := context.WithCancel(ctx)
	go func() {
		<-collectorCtx.Done()
		close(stopCh)
		reportErr(ctx, errCh, nil)
	}()
	handle := &mockCollectorHandle{
		stopCh: stopCh,
		cancel: collectorCancel,
	}
	if e.collectorStarted != nil {
		e.collectorStarted <- struct{}{}
	}
	return handle, nil
}

var _ collectorHandle = &mockCollectorHandle{}

type mockCollectorHandle struct {
	stopCh chan struct{}
	cancel context.CancelFunc
}

func (h *mockCollectorHandle) Stop(waitTime time.Duration) {
	h.cancel()
	select {
	case <-time.After(waitTime):
	case <-h.stopCh:
	}
}

func (h *mockCollectorHandle) Stopped() bool {
	select {
	case <-h.stopCh:
		return true
	default:
		return false
	}
}

// EventListener listens to the events from the OTelManager and stores the latest error and status.
type EventListener struct {
	mtx             sync.Mutex
	err             *EventTime[error]
	collectorStatus *EventTime[*status.AggregateStatus]
	componentStates *EventTime[[]runtime.ComponentComponentState]
}

// Listen starts listening to the error and status channels. It updates the latest error and status in the
// EventListener.
func (e *EventListener) Listen(
	ctx context.Context,
	errorCh <-chan error,
	collectorStatusCh <-chan *status.AggregateStatus,
	componentStateCh <-chan []runtime.ComponentComponentState,
) {
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-collectorStatusCh:
			e.mtx.Lock()
			e.collectorStatus = &EventTime[*status.AggregateStatus]{val: c, time: time.Now()}
			e.mtx.Unlock()
		case c := <-errorCh:
			e.mtx.Lock()
			e.err = &EventTime[error]{val: c, time: time.Now()}
			e.mtx.Unlock()
		case componentStates := <-componentStateCh:
			e.mtx.Lock()
			e.componentStates = &EventTime[[]runtime.ComponentComponentState]{val: componentStates, time: time.Now()}
			e.mtx.Unlock()
		}
	}
}

// getError retrieves the latest error from the EventListener.
func (e *EventListener) getError() error {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	return e.err.Value()
}

// getCollectorStatus retrieves the latest collector status from the EventListener.
func (e *EventListener) getCollectorStatus() *status.AggregateStatus {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	return e.collectorStatus.Value()
}

// EnsureHealthy ensures that the OTelManager is healthy by checking the latest error and status.
func (e *EventListener) EnsureHealthy(t *testing.T, u time.Time) {
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		e.mtx.Lock()
		latestErr := e.err
		latestStatus := e.collectorStatus
		e.mtx.Unlock()

		// we expect to have a reported error which is nil and a reported status which is StatusOK
		require.NotNil(collect, latestErr)
		assert.Nil(collect, latestErr.Value())
		assert.False(collect, latestErr.Before(u))
		require.NotNil(collect, latestStatus)
		require.NotNil(collect, latestStatus.Value())
		assert.False(collect, latestStatus.Before(u))
		require.Equal(collect, componentstatus.StatusOK, latestStatus.Value().Status())
	}, 60*time.Second, 1*time.Second, "otel collector never got healthy")
}

// EnsureFatal ensures that the OTelManager is fatal by checking the latest error and status.
func (e *EventListener) EnsureFatal(t *testing.T, u time.Time, extraT ...func(collectT *assert.CollectT, latestErr *EventTime[error], latestStatus *EventTime[*status.AggregateStatus])) {
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		e.mtx.Lock()
		latestErr := e.err
		latestStatus := e.collectorStatus
		e.mtx.Unlock()

		// we expect to have a reported error which is nil and a reported status which is StatusOK
		require.NotNil(collect, latestErr)
		assert.Nil(collect, latestErr.Value())
		assert.False(collect, latestErr.Before(u))
		require.NotNil(collect, latestStatus)
		require.NotNil(collect, latestStatus.Value())
		assert.False(collect, latestStatus.Before(u))
		require.Equal(collect, componentstatus.StatusFatalError, latestStatus.Value().Status())

		// extra checks
		for _, et := range extraT {
			et(collect, latestErr, latestStatus)
		}
	}, 60*time.Second, 1*time.Second, "otel collector never fatal")
}

// EnsureOffWithoutError ensures that the OTelManager is off without an error by checking the latest error and status.
func (e *EventListener) EnsureOffWithoutError(t *testing.T, u time.Time) {
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		e.mtx.Lock()
		latestErr := e.err
		latestStatus := e.collectorStatus
		e.mtx.Unlock()

		// we expect to have a reported error which is nil and a reported status which is nil
		require.NotNil(collect, latestErr)
		assert.Nil(collect, latestErr.Value())
		assert.False(collect, latestErr.Before(u))
		require.NotNil(collect, latestStatus)
		assert.Nil(collect, latestStatus.Value())
		assert.False(collect, latestStatus.Before(u))
	}, 60*time.Second, 1*time.Second, "otel collector never stopped without an error")
}

// EnsureOffWithError ensures that the OTelManager is off with an error by checking the latest error and status.
func (e *EventListener) EnsureOffWithError(t *testing.T, u time.Time) {
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		e.mtx.Lock()
		latestErr := e.err
		latestStatus := e.collectorStatus
		e.mtx.Unlock()

		// we expect to have a reported error which is not nil and a reported status which is nil
		require.False(collect, latestErr == nil || latestErr.Before(u) || latestErr.Value() == nil)
		require.False(collect, latestStatus == nil || latestStatus.Before(u) || latestStatus.Value() != nil)
	}, 60*time.Second, 1*time.Second, "otel collector never errored with an error")
}

// EventTime is a wrapper around a time.Time and a value of type T. It provides methods to compare the time and retrieve the value.
type EventTime[T interface{}] struct {
	time time.Time
	val  T
}

// Before checks if the EventTime's time is before the given time u.
func (t *EventTime[T]) Before(u time.Time) bool {
	return t != nil && t.time.Before(u)
}

// Value retrieves the value of type T from the EventTime. If the EventTime is nil, it returns the zero value of T.
func (t *EventTime[T]) Value() T {
	if t == nil {
		var zero T
		return zero
	}
	return t.val
}

// Time retrieves the time associated with the EventTime. If the EventTime is nil, it returns the zero value of time.Time.
func (t *EventTime[T]) Time() time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.time
}

func countHealthCheckExtensionStatuses(status *status.AggregateStatus) uint {
	extensions, ok := status.ComponentStatusMap["extensions"]
	if !ok {
		return 0
	}

	count := uint(0)
	for key := range extensions.ComponentStatusMap {
		if strings.HasPrefix(key, "extension:healthcheckv2/") {
			count++
		}
	}

	return count
}

func TestOTelManager_Run(t *testing.T) {
	wd, erWd := os.Getwd()
	require.NoError(t, erWd, "cannot get working directory")

	testBinary := filepath.Join(wd, "testing", "testing")
	require.FileExists(t, testBinary, "testing binary not found")

	const waitTimeForStop = 30 * time.Second

	for _, tc := range []struct {
		name                string
		execModeFn          func(collectorRunErr chan error) (collectorExecution, error)
		restarter           collectorRecoveryTimer
		skipListeningErrors bool
		testFn              func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error)
	}{
		{
			name: "subprocess collector config updates",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				// ensure that it got healthy
				cfg := confmap.NewFromStringMap(testConfig)
				updateTime := time.Now()
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)

				// trigger update
				updateTime = time.Now()
<<<<<<< HEAD
				ok := cfg.Delete("service::telemetry::logs::level") // modify the config
				require.True(t, ok)
				m.Update(cfg, nil)
=======
				require.NoError(t, cfg.Merge(confmap.NewFromStringMap(map[string]any{
					"service": map[string]any{
						"telemetry": map[string]any{
							"logs": map[string]any{"level": "debug"},
						},
					},
				})))
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)

				// no configuration should stop the runner
				updateTime = time.Now()
<<<<<<< HEAD
				m.Update(nil, nil)
=======
				m.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureOffWithoutError(t, updateTime)
				assert.True(t, m.recoveryTimer.IsStopped(), "restart timer should be stopped")
				assert.Equal(t, uint32(0), m.recoveryRetries.Load(), "recovery retries should be 0")
			},
		},
		{
			name: "subprocess collector stopped gracefully outside manager",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				// ensure that it got healthy
				cfg := confmap.NewFromStringMap(testConfig)
				updateTime := time.Now()
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)

				// stop it, this should be restarted by the manager
				updateTime = time.Now()
				execHandle := exec.getProcessHandle()
				require.NotNil(t, execHandle, "execModeFn handle should not be nil")
				execHandle.Stop(waitTimeForStop)
				e.EnsureHealthy(t, updateTime)
				assert.EqualValues(t, 0, countHealthCheckExtensionStatuses(e.getCollectorStatus()), "health check extension status count should be 0")

				// no configuration should stop the runner
				updateTime = time.Now()
<<<<<<< HEAD
				m.Update(nil, nil)
=======
				m.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureOffWithoutError(t, updateTime)
				assert.True(t, m.recoveryTimer.IsStopped(), "restart timer should be stopped")
				assert.Equal(t, uint32(0), m.recoveryRetries.Load(), "recovery retries should be 0")
			},
		},
		{
			name: "subprocess collector killed outside manager",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				// ensure that it got healthy
				cfg := confmap.NewFromStringMap(testConfig)
				updateTime := time.Now()
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)
				assert.EqualValues(t, 0, countHealthCheckExtensionStatuses(e.getCollectorStatus()), "health check extension status count should be 0")

				var oldPHandle *procHandle
				// repeatedly kill the collector
				for i := 0; i < 3; i++ {
					// kill it
					handle := exec.getProcessHandle()
					require.NotNil(t, handle, "execModeFn handle should not be nil, iteration ", i)
					pHandle, ok := handle.(*procHandle)
					require.True(t, ok, "execModeFn handle should be of type procHandle, iteration ", i)
					if oldPHandle != nil {
						require.NotEqual(t, pHandle.processInfo.PID, oldPHandle.processInfo.PID, "processes PIDs should be different, iteration ", i)
					}
					oldPHandle = pHandle
					require.NoError(t, pHandle.processInfo.Kill(), "failed to kill collector process, iteration ", i)
					// the collector should restart and report healthy
					updateTime = time.Now()
					e.EnsureHealthy(t, updateTime)
					assert.EqualValues(t, 0, countHealthCheckExtensionStatuses(e.getCollectorStatus()), "health check extension status count should be 0")
				}

				seenRecoveredTimes := m.recoveryRetries.Load()

				// no configuration should stop the runner
				updateTime = time.Now()
<<<<<<< HEAD
				m.Update(nil, nil)
=======
				m.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureOffWithoutError(t, updateTime)
				assert.True(t, m.recoveryTimer.IsStopped(), "restart timer should be stopped")
				assert.Equal(t, uint32(3), seenRecoveredTimes, "recovery retries should be 3")
			},
		},
		{
			name: "subprocess collector panics restarts",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				err := os.Setenv("TEST_SUPERVISED_COLLECTOR_PANIC", (3 * time.Second).String())
				require.NoError(t, err, "failed to set TEST_SUPERVISED_COLLECTOR_PANIC env var")
				t.Cleanup(func() {
					_ = os.Unsetenv("TEST_SUPERVISED_COLLECTOR_PANIC")
				})

				cfg := confmap.NewFromStringMap(testConfig)
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

				seenRecoveredTimes := uint32(0)
				require.Eventually(t, func() bool {
					seenRecoveredTimes = m.recoveryRetries.Load()
					return seenRecoveredTimes > 2
				}, time.Minute, time.Second, "expected recovered times to be at least 3, got %d", seenRecoveredTimes)

				err = os.Unsetenv("TEST_SUPERVISED_COLLECTOR_PANIC")
				require.NoError(t, err, "failed to unset TEST_SUPERVISED_COLLECTOR_PANIC env var")
				updateTime := time.Now()
				e.EnsureHealthy(t, updateTime)

				// no configuration should stop the runner
				updateTime = time.Now()
<<<<<<< HEAD
				m.Update(nil, nil)
=======
				m.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureOffWithoutError(t, updateTime)
				require.True(t, m.recoveryTimer.IsStopped(), "restart timer should be stopped")
				assert.GreaterOrEqual(t, uint32(3), seenRecoveredTimes, "recovery retries should be 3")
			},
		},
		{
			name: "subprocess collector panics reports fatal",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				// panic instantly always
				err := os.Setenv("TEST_SUPERVISED_COLLECTOR_PANIC", "0s")
				require.NoError(t, err, "failed to set TEST_SUPERVISED_COLLECTOR_PANIC env var")
				t.Cleanup(func() {
					_ = os.Unsetenv("TEST_SUPERVISED_COLLECTOR_PANIC")
				})

				cfg := confmap.NewFromStringMap(testConfig)
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

				// ensure that it reports a generic fatal error for all components, a panic cannot be assigned to
				// a specific component in the collector
				e.EnsureFatal(t, time.Now().Add(time.Second), func(collectT *assert.CollectT, _ *EventTime[error], latestStatus *EventTime[*status.AggregateStatus]) {
					status := latestStatus.Value()

					// healthcheck auto added
					extensions, ok := status.ComponentStatusMap["extensions"]
					require.True(collectT, ok, "extensions should be present")
					assert.Equal(collectT, extensions.Status(), componentstatus.StatusFatalError)

					metrics, ok := status.ComponentStatusMap["pipeline:metrics"]
					require.True(collectT, ok, "pipeline metrics should be present")
					assert.Equal(collectT, metrics.Status(), componentstatus.StatusFatalError)

					logs, ok := status.ComponentStatusMap["pipeline:logs"]
					require.True(collectT, ok, "pipeline logs should be present")
					assert.Equal(collectT, logs.Status(), componentstatus.StatusFatalError)

					traces, ok := status.ComponentStatusMap["pipeline:traces"]
					require.True(collectT, ok, "pipeline traces should be present")
					assert.Equal(collectT, traces.Status(), componentstatus.StatusFatalError)
				})
			},
		},
		{
			name: "subprocess collector killed if delayed and manager is stopped",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				subprocessExec, err := newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
				if err != nil {
					return nil, err
				}
				subprocessExec.reportErrFn = func(ctx context.Context, errCh chan error, err error) {
					// override the reportErrFn to send the error to this test collectorRunErr channel
					// so we can listen to subprocess run errors
					if errCh != collectorRunErr {
						// if the error channel is not the one we expect, forward the error to the original reportErrFn
						reportErr(ctx, errCh, err)
						return
					}
					collectorRunErr <- err
				}
				return &testExecution{exec: subprocessExec}, nil
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				delayDuration := 40 * time.Second // the otel manager stop timeout is waitTimeForStop (30 seconds)
				t.Setenv("TEST_SUPERVISED_COLLECTOR_DELAY", delayDuration.String())

				// ensure that it got healthy
				cfg := confmap.NewFromStringMap(testConfig)
				updateTime := time.Now()
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)

				// stop the manager to simulate that elastic-agent is shutting down
				managerCtxCancel()

				// wait for the manager to report done
				select {
				case <-m.doneChan:
				case <-time.After(10 * time.Second):
					require.Fail(t, "manager should have reported done")
				case <-t.Context().Done():
					return
				}

				// wait for the subprocess to exit by checking the collectorRunErr channel
				select {
				case err := <-collectorRunErr:
					require.Error(t, err, "process should have exited with an error")
				case <-t.Context().Done():
					return
				case <-time.After(2 * waitTimeForStop):
					require.Fail(t, "timeout waiting for process to exit")
				}
			},
		},
		{
			name: "subprocess collector gracefully exited if delayed a bit and manager is stopped",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				subprocessExec, err := newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
				if err != nil {
					return nil, err
				}
				subprocessExec.reportErrFn = func(ctx context.Context, errCh chan error, err error) {
					// override the reportErrFn to send the error to this test collectorRunErr channel
					// so we can listen to subprocess run errors
					if errCh != collectorRunErr {
						// if the error channel is not the one we expect, forward the error to the original reportErrFn
						reportErr(ctx, errCh, err)
						return
					}
					collectorRunErr <- err
				}
				return &testExecution{exec: subprocessExec}, nil
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				delayDuration := 5 * time.Second // the otel manager stop timeout is waitTimeForStop (30 seconds)
				t.Setenv("TEST_SUPERVISED_COLLECTOR_DELAY", delayDuration.String())

				// ensure that it got healthy
				cfg := confmap.NewFromStringMap(testConfig)
				updateTime := time.Now()
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)

				// stop the manager to simulate that elastic-agent is shutting down
				managerCtxCancel()

				// wait for the manager to report done
				select {
				case <-m.doneChan:
				case <-time.After(10 * time.Second):
					require.Fail(t, "manager should have reported done")
				case <-t.Context().Done():
					return
				}

				// wait for the subprocess to exit by checking the collectorRunErr channel
				select {
				case err := <-collectorRunErr:
					require.NoError(t, err, "process should have exited without an error")
				case <-t.Context().Done():
					return
				case <-time.After(2 * waitTimeForStop):
					require.Fail(t, "timeout waiting for process to exit")
				}
			},
		},
		{
			name: "subprocess user has healthcheck extension",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {

				subprocessExec, ok := exec.exec.(*subprocessExecution)
				require.True(t, ok, "execution mode isn't subprocess")

				cfg := confmap.NewFromStringMap(testConfig)

				nsUUID, err := uuid.NewV4()
				require.NoError(t, err, "failed to create a uuid")

				componentType, err := otelComponent.NewType(healthCheckExtensionName)
				require.NoError(t, err, "failed to create component type")

				healthCheckExtensionID := otelComponent.NewIDWithName(componentType, nsUUID.String()).String()

				ports, err := findRandomTCPPorts(3)
				require.NoError(t, err, "failed to find random tcp ports")
				subprocessExec.collectorHealthCheckPort = ports[0]
				subprocessExec.collectorMetricsPort = ports[1]
				err = injectHealthCheckV2Extension(cfg, healthCheckExtensionID, ports[2])
				require.NoError(t, err, "failed to inject user health extension")

				updateTime := time.Now()
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureHealthy(t, updateTime)

				assert.EqualValues(t, 1, countHealthCheckExtensionStatuses(e.getCollectorStatus()), "health check extension status count should be 1")
			},
		},
		{
			name: "subprocess collector empty config",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter:           newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			skipListeningErrors: true,
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				// Errors channel is non-blocking, should be able to send an Update that causes an error multiple
				// times without it blocking on sending over the errCh.
				for range 3 {
					// empty config
					//
					// this is really validating a flow that is not possible with the elastic-agent
					// if the OTEL configuration is determined to be empty then it will not be ran
					//
					// this does give a good test of a truly invalid configuration
					cfg := confmap.New() // empty config
<<<<<<< HEAD
					m.Update(cfg, nil)
=======
					m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

					// delay between updates to ensure the collector will have to fail
					<-time.After(100 * time.Millisecond)
				}

				// because of the retry logic and timing we need to ensure
				// that this keeps retrying to see the error and only store
				// an actual error
				//
				// a nil error just means that the collector is trying to restart
				// which clears the error on the restart loop
				timeoutCh := time.After(time.Second * 5)
				var err error
			outer:
				for {
					select {
					case e := <-m.Errors():
						if e != nil {
							err = e
							break outer
						}
					case <-timeoutCh:
						break outer
					}
				}
				assert.Error(t, err, "otel manager should have returned an error")
			},
		},
		{
			name: "subprocess collector failed to start",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
			},
			restarter: newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute),
			testFn: func(t *testing.T, m *OTelManager, e *EventListener, exec *testExecution, managerCtxCancel context.CancelFunc, collectorRunErr chan error) {
				// not valid receivers/exporters
				//
				// this needs to be reported as status errors
				cfg := confmap.NewFromStringMap(map[string]interface{}{
					"receivers": map[string]interface{}{
						"invalid_receiver": map[string]interface{}{},
					},
					"exporters": map[string]interface{}{
						"invalid_exporter": map[string]interface{}{},
					},
					"service": map[string]interface{}{
						"pipelines": map[string]interface{}{
							"traces": map[string]interface{}{
								"receivers": []string{"invalid_receiver"},
								"exporters": []string{"invalid_exporter"},
							},
						},
					},
				})
<<<<<<< HEAD
				m.Update(cfg, nil)
=======
				m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				e.EnsureFatal(t, time.Now().Add(time.Second), func(collectT *assert.CollectT, _ *EventTime[error], latestStatus *EventTime[*status.AggregateStatus]) {
					status := latestStatus.Value()

					// healthcheck auto added
					_, ok := status.ComponentStatusMap["extensions"]
					require.True(collectT, ok, "extensions should be present")

					traces, ok := status.ComponentStatusMap["pipeline:traces"]
					require.True(collectT, ok, "pipeline traces should be present")
					assert.Equal(collectT, traces.Status(), componentstatus.StatusFatalError)

					exporter, ok := traces.ComponentStatusMap["exporter:invalid_exporter"]
					require.True(collectT, ok, "exporter should be present")
					receiver, ok := traces.ComponentStatusMap["receiver:invalid_receiver"]
					require.True(collectT, ok, "receiver should be present")

					// both invalid_receiver and invalid_exporter are invalid
					assert.Equal(collectT, exporter.Status(), componentstatus.StatusFatalError)
					assert.Equal(collectT, receiver.Status(), componentstatus.StatusFatalError)
				})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			l, _ := loggertest.New("otel")
			base, obs := loggertest.New("otel")

			m := &OTelManager{
				logger:            l,
				baseLogger:        base,
				errCh:             make(chan error, 1), // holds at most one error
				updateCh:          make(chan configUpdate, 1),
				collectorStatusCh: make(chan *status.AggregateStatus),
				componentStateCh:  make(chan []runtime.ComponentComponentState, 1),
				doneChan:          make(chan struct{}),
				collectorRunErr:   make(chan error, 1),
				recoveryTimer:     tc.restarter,
				stopTimeout:       waitTimeForStop,
			}

<<<<<<< HEAD
			executionMode, err := tc.execModeFn(m.collectorRunErr)
			require.NoError(t, err, "failed to create execution mode")
			testExecutionMode := &testExecution{exec: executionMode}
			m.execution = testExecutionMode
=======
			m, err := NewOTelManager(l, logp.InfoLevel, base, &info.AgentInfo{}, nil, waitTimeForStop, factory, true)
			require.NoError(t, err, "could not create otel manager")
			m.recoveryTimer = tc.restarter
			if tc.makeExecFactory != nil {
				m.collectorRunErr = collectorRunErr
			}
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

			eListener := &EventListener{}
			defer func() {
				if !t.Failed() {
					return
				}
				t.Logf("latest received err: %s", eListener.getError())
				t.Logf("latest received status: %s", statusToYaml(eListener.getCollectorStatus()))
				for _, entry := range obs.All() {
					t.Logf("%+v", entry)
				}
			}()

			runWg := sync.WaitGroup{}
			runWg.Add(1)
			go func() {
				defer runWg.Done()
				if !tc.skipListeningErrors {
					eListener.Listen(ctx, m.Errors(), m.WatchCollector(), m.WatchComponents())
				} else {
					eListener.Listen(ctx, nil, m.WatchCollector(), m.WatchComponents())
				}
			}()

			var runErr error
			runWg.Add(1)
			managerCtx, managerCancel := context.WithCancel(ctx)
			go func() {
				defer runWg.Done()
				runErr = m.Run(managerCtx)
			}()

			tc.testFn(t, m, eListener, testExecutionMode, managerCancel, m.collectorRunErr)

			cancel()
			runWg.Wait()
			if !errors.Is(runErr, context.Canceled) {
				t.Errorf("otel manager returned unexpected error: %v", runErr)
			}
		})
	}
}

func TestOTelManager_Logging(t *testing.T) {
	wd, erWd := os.Getwd()
	require.NoError(t, erWd, "cannot get working directory")

<<<<<<< HEAD
	testBinary := filepath.Join(wd, "testing", "testing")
=======
	testBinary := filepath.Join(wd, "..", "..", "..", "..", "internal", "edot", "testing", "testing")
	require.FileExists(t, testBinary, "testing binary not found")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const waitTimeForStop = 30 * time.Second

	tmp := t.TempDir()
	pathstest.SetTop(t, tmp)
	pathstest.SetLogs(t, filepath.Join(tmp, "logs"))

	l, _ := loggertest.New("otel-manager")

	t.Setenv("TEST_SUPERVISED_COLLECTOR_EMIT_EVENT_LOG", "1")

	factory, _ := testExecutionFactory(testBinary, nil)

	collectorLogger, err := logger.NewNamedLogger(CollectorLogFileName, logger.DefaultLoggingConfig(), logger.DefaultEventLoggingConfig())
	require.NoError(t, err, "could not create collector logger")

	m, err := NewOTelManager(l, logp.InfoLevel, collectorLogger, &info.AgentInfo{}, nil, waitTimeForStop, factory, true)
	require.NoError(t, err, "could not create otel manager")

	var wg sync.WaitGroup
	wg.Go(func() {
		err := m.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled, "otel manager should be cancelled")
	})

	// watch is synchronous, so we need to read from it to avoid blocking the manager
	wg.Go(func() {
		for {
			select {
			case <-m.WatchCollector():
			case <-ctx.Done():
				return
			}
		}
	})

	cfg := confmap.NewFromStringMap(testConfigDebugLogLevel)
	m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})

	// Normal collector logs must appear in the dedicated log file, not in the agent's own log.
	logFileGlob := filepath.Join(paths.BuildLogs(), CollectorLogFileName+"-*.ndjson")
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		matches, globErr := filepath.Glob(logFileGlob)
		require.NoError(collect, globErr)
		require.NotEmpty(collect, matches, "collector log file should exist at %s", logFileGlob)

		data, readErr := os.ReadFile(matches[0])
		require.NoError(collect, readErr)
		assert.Contains(collect, string(data), "Internal metrics telemetry disabled",
			"expected log message not found in collector log file")
		assert.NotContains(collect, string(data), `"log.type":"event"`,
			"event line should not leak into the collector's normal log file")
	}, time.Second*10, time.Second)

	// Event-tagged lines must be routed to the collector's own events log file.
	eventLogFileGlob := filepath.Join(paths.BuildLogs(), "events", CollectorLogFileName+"-event-log-*.ndjson")
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		matches, globErr := filepath.Glob(eventLogFileGlob)
		require.NoError(collect, globErr)
		require.NotEmpty(collect, matches, "collector event log file should exist at %s", eventLogFileGlob)

		data, readErr := os.ReadFile(matches[0])
		require.NoError(collect, readErr)
		assert.Contains(collect, string(data), "Publish event: test event log",
			"event line should be routed to the collector's events log file")
	}, time.Second*10, time.Second)

	cancel()
	wg.Wait()
}

// TestOTelManager_PartialReceiverReload drives the real supervised collector
// subprocess through the manager and verifies that adding a receiver to an
// existing pipeline results in a partial receiver reload (feature gates
// service.partialReload / service.partialReloadReceivers, passed by
// newSubprocessExecution) rather than a full service restart.
func TestOTelManager_PartialReceiverReload(t *testing.T) {
	wd, erWd := os.Getwd()
	require.NoError(t, erWd, "cannot get working directory")

	testBinary := filepath.Join(wd, "..", "..", "..", "..", "internal", "edot", "testing", "testing")
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
	require.FileExists(t, testBinary, "testing binary not found")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const waitTimeForStop = 30 * time.Second

	base, obs := loggertest.New("otel")
	l, _ := loggertest.New("otel-manager")

<<<<<<< HEAD
	for _, tc := range []struct {
		name       string
		execModeFn func(collectorRunErr chan error) (collectorExecution, error)
	}{
		{
			name: "subprocess execution",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), 0, 0)
=======
	factory, _ := testExecutionFactory(testBinary, nil)
	m, err := NewOTelManager(l, logp.InfoLevel, base, &info.AgentInfo{}, nil, waitTimeForStop, factory, true)
	require.NoError(t, err, "could not create otel manager")

	go func() {
		err := m.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled, "otel manager should be cancelled")
	}()
	go func() {
		for {
			select {
			case <-m.WatchCollector():
			case <-ctx.Done():
				return
			}
		}
	}()

	countMsg := func(msg string) int {
		n := 0
		for _, entry := range obs.All() {
			if strings.Contains(entry.Message, msg) {
				n++
			}
		}
		return n
	}

	// initial config: single nop receiver feeding a logs pipeline.
	initialCfg := map[string]interface{}{
		"receivers":  map[string]interface{}{"nop": map[string]interface{}{}},
		"processors": map[string]interface{}{"batch": map[string]interface{}{}},
		"exporters":  map[string]interface{}{"nop": map[string]interface{}{}},
		"service": map[string]interface{}{
			"telemetry": map[string]interface{}{
				"metrics": map[string]interface{}{"level": "none", "readers": []any{}},
			},
			"pipelines": map[string]interface{}{
				"logs": map[string]interface{}{
					"receivers":  []string{"nop"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the execution mode passed here is overridden below so it is irrelevant
			m, err := NewOTelManager(l, logp.DebugLevel, base, SubprocessExecutionMode, nil, nil, nil, waitTimeForStop)
			require.NoError(t, err, "could not create otel manager")

			executionMode, err := tc.execModeFn(m.collectorRunErr)
			require.NoError(t, err, "failed to create execution mode")
			testExecutionMode := &testExecution{exec: executionMode}
			m.execution = testExecutionMode

			go func() {
				err := m.Run(ctx)
				assert.ErrorIs(t, err, context.Canceled, "otel manager should be cancelled")
			}()

			// watch is synchronous, so we need to read from it to avoid blocking the manager
			go func() {
				for {
					select {
					case <-m.WatchCollector():
					case <-ctx.Done():
						return
					}
				}
			}()

			cfg := confmap.NewFromStringMap(testConfig)
			m.Update(cfg, nil)

			// the collector should log to the base logger
			assert.EventuallyWithT(t, func(collect *assert.CollectT) {
				logs := obs.All()
				require.NotEmpty(collect, logs, "Logs should not be empty")
				firstMessage := logs[0].Message
				assert.Equal(collect, firstMessage, "Internal metrics telemetry disabled")
			}, time.Second*10, time.Second)
		})
	}
<<<<<<< HEAD
=======
	m.Update(ConfigUpdate{CollectorConfig: confmap.NewFromStringMap(initialCfg), AgentLogLevel: logp.InfoLevel})

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Positive(collect, countMsg("Everything is ready. Begin running and processing data"),
			"collector did not start")
	}, 30*time.Second, 500*time.Millisecond)

	// updated config: add a second nop receiver to the same logs pipeline. This is
	// a receiver-only change, so the collector should reload only the receivers.
	updatedCfg := map[string]interface{}{
		"receivers": map[string]interface{}{
			"nop":   map[string]interface{}{},
			"nop/2": map[string]interface{}{},
		},
		"processors": map[string]interface{}{"batch": map[string]interface{}{}},
		"exporters":  map[string]interface{}{"nop": map[string]interface{}{}},
		"service": map[string]interface{}{
			"telemetry": map[string]interface{}{
				"metrics": map[string]interface{}{"level": "none", "readers": []any{}},
			},
			"pipelines": map[string]interface{}{
				"logs": map[string]interface{}{
					"receivers":  []string{"nop", "nop/2"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
			},
		},
	}
	restartsBefore := countMsg("Config updated, restart service")
	m.Update(ConfigUpdate{CollectorConfig: confmap.NewFromStringMap(updatedCfg), AgentLogLevel: logp.InfoLevel})

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Positive(collect, countMsg("Config updated, performing partial receiver reload"),
			"collector did not perform a partial receiver reload after a receiver-only change")
	}, 30*time.Second, 500*time.Millisecond)

	assert.Equal(t, restartsBefore, countMsg("Config updated, restart service"),
		"collector performed a full service restart instead of a partial receiver reload")
}

// TestOTelManager_FullReloadWhenPartialReloadDisabled verifies that when partial
// reload is disabled, a receiver-only config change triggers a full service
// restart rather than a partial receiver reload.
func TestOTelManager_FullReloadWhenPartialReloadDisabled(t *testing.T) {
	wd, erWd := os.Getwd()
	require.NoError(t, erWd, "cannot get working directory")

	testBinary := filepath.Join(wd, "..", "..", "..", "..", "internal", "edot", "testing", "testing")
	require.FileExists(t, testBinary, "testing binary not found")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const waitTimeForStop = 30 * time.Second

	base, obs := loggertest.New("otel")
	l, _ := loggertest.New("otel-manager")

	// Use an inner factory that explicitly disables partial reload.
	innerFactory := func(collectorPath, healthCheckExtID string, healthCheckPort int) (collectorExecution, error) {
		return newSubprocessExecution(collectorPath, healthCheckExtID, healthCheckPort, false)
	}
	factory, _ := testExecutionFactory(testBinary, innerFactory)
	m, err := NewOTelManager(l, logp.InfoLevel, base, &info.AgentInfo{}, nil, waitTimeForStop, factory, false)
	require.NoError(t, err, "could not create otel manager")

	go func() {
		err := m.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled, "otel manager should be cancelled")
	}()
	go func() {
		for {
			select {
			case <-m.WatchCollector():
			case <-ctx.Done():
				return
			}
		}
	}()

	countMsg := func(msg string) int {
		n := 0
		for _, entry := range obs.All() {
			if strings.Contains(entry.Message, msg) {
				n++
			}
		}
		return n
	}

	// initial config: single nop receiver feeding a logs pipeline.
	initialCfg := map[string]interface{}{
		"receivers":  map[string]interface{}{"nop": map[string]interface{}{}},
		"processors": map[string]interface{}{"batch": map[string]interface{}{}},
		"exporters":  map[string]interface{}{"nop": map[string]interface{}{}},
		"service": map[string]interface{}{
			"telemetry": map[string]interface{}{
				"metrics": map[string]interface{}{"level": "none", "readers": []any{}},
			},
			"pipelines": map[string]interface{}{
				"logs": map[string]interface{}{
					"receivers":  []string{"nop"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
			},
		},
	}
	m.Update(ConfigUpdate{CollectorConfig: confmap.NewFromStringMap(initialCfg), AgentLogLevel: logp.InfoLevel})

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Positive(collect, countMsg("Everything is ready. Begin running and processing data"),
			"collector did not start")
	}, 30*time.Second, 500*time.Millisecond)

	// updated config: add a second nop receiver to the same logs pipeline.
	// With partial reload disabled this must trigger a full service restart.
	updatedCfg := map[string]interface{}{
		"receivers": map[string]interface{}{
			"nop":   map[string]interface{}{},
			"nop/2": map[string]interface{}{},
		},
		"processors": map[string]interface{}{"batch": map[string]interface{}{}},
		"exporters":  map[string]interface{}{"nop": map[string]interface{}{}},
		"service": map[string]interface{}{
			"telemetry": map[string]interface{}{
				"metrics": map[string]interface{}{"level": "none", "readers": []any{}},
			},
			"pipelines": map[string]interface{}{
				"logs": map[string]interface{}{
					"receivers":  []string{"nop", "nop/2"},
					"processors": []string{"batch"},
					"exporters":  []string{"nop"},
				},
			},
		},
	}
	restartsBeforeUpdate := countMsg("Config updated, restart service")
	m.Update(ConfigUpdate{CollectorConfig: confmap.NewFromStringMap(updatedCfg), AgentLogLevel: logp.InfoLevel})

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Greater(collect, countMsg("Config updated, restart service"), restartsBeforeUpdate,
			"collector did not perform a full service restart after config change with partial reload disabled")
	}, 30*time.Second, 500*time.Millisecond)

	assert.Equal(t, 0, countMsg("Config updated, performing partial receiver reload"),
		"collector performed a partial receiver reload even though partial reload was disabled")
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
}

func TestOTelManager_Ports(t *testing.T) {
	ports, err := findRandomTCPPorts(2)
	require.NoError(t, err)
	healthCheckPort, metricsPort := ports[0], ports[1]
	agentCollectorConfig := configuration.CollectorConfig{
		HealthCheckConfig: configuration.CollectorHealthCheckConfig{
			Endpoint: fmt.Sprintf("http://localhost:%d", healthCheckPort),
		},
		TelemetryConfig: configuration.CollectorTelemetryConfig{
			Endpoint: fmt.Sprintf("http://localhost:%d", metricsPort),
		},
	}

	wd, erWd := os.Getwd()
	require.NoError(t, erWd, "cannot get working directory")

	testBinary := filepath.Join(wd, "testing", "testing")
	require.FileExists(t, testBinary, "testing binary not found")

	const waitTimeForStop = 30 * time.Second

	for _, tc := range []struct {
		name               string
		execModeFn         func(collectorRunErr chan error) (collectorExecution, error)
		healthCheckEnabled bool
	}{
		{
			name: "subprocess execution",
			execModeFn: func(collectorRunErr chan error) (collectorExecution, error) {
				hcUUID, err := uuid.NewV4()
				if err != nil {
					return nil, fmt.Errorf("cannot generate UUID: %w", err)
				}
				return newSubprocessExecution(logp.DebugLevel, testBinary, hcUUID.String(), metricsPort, healthCheckPort)
			},
			healthCheckEnabled: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, obs := loggertest.New("otel")
			l, _ := loggertest.New("otel-manager")
			ctx := t.Context()

			t.Cleanup(func() {
				if t.Failed() {
					for _, log := range obs.All() {
						t.Logf("%+v", log)
					}
				}
			})

			// the execution mode passed here is overridden below so it is irrelevant
			m, err := NewOTelManager(
				l,
<<<<<<< HEAD
				logp.DebugLevel,
				base, SubprocessExecutionMode,
				nil,
=======
				logp.InfoLevel,
				base,
				&info.AgentInfo{},

>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
				&agentCollectorConfig,
				nil,
				waitTimeForStop,
			)
			require.NoError(t, err, "could not create otel manager")

			executionMode, err := tc.execModeFn(m.collectorRunErr)
			require.NoError(t, err, "failed to create execution mode")
			testExecutionMode := &testExecution{exec: executionMode}
			m.execution = testExecutionMode

			go func() {
				err := m.Run(ctx)
				assert.ErrorIs(t, err, context.Canceled, "otel manager should be cancelled")
			}()

			go func() {
				for {
					select {
					case colErr := <-m.Errors():
						require.NoError(t, colErr, "otel manager should not return errors")
					case <-m.WatchComponents(): // ensure we receive component updates
					case <-ctx.Done():
						return
					}
				}
			}()

			cfg := confmap.NewFromStringMap(testConfig)
			cfg.Delete("service::telemetry::metrics::level") // change this to default
<<<<<<< HEAD
			m.Update(cfg, nil)
=======
			m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

			// wait until status reflects the config update
			require.EventuallyWithT(t, func(collect *assert.CollectT) {
				select {
				case collectorStatus := <-m.WatchCollector():
					require.NotNil(collect, collectorStatus, "collector status should not be nil")
					assert.Equal(collect, componentstatus.StatusOK, collectorStatus.Status())
					assert.NotEmpty(collect, collectorStatus.ComponentStatusMap)
				case <-ctx.Done():
					require.NoError(collect, ctx.Err())
				}
			}, time.Second*10, time.Second)

			// the collector should expose its status and metrics on the set ports
			healthCheckUrl := fmt.Sprintf("http://localhost:%d%s", healthCheckPort, healthCheckHealthStatusPath)
			metricsUrl := fmt.Sprintf("http://localhost:%d/metrics", metricsPort)
			urlsToCheck := []string{metricsUrl}
			if tc.healthCheckEnabled {
				urlsToCheck = append(urlsToCheck, healthCheckUrl)
			}
			for _, url := range urlsToCheck {
				assert.EventuallyWithT(t, func(collect *assert.CollectT) {
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
					assert.NoError(collect, err)
					resp, err := http.DefaultClient.Do(req)
					require.NoError(collect, err)
					defer func() {
						_ = resp.Body.Close()
					}()
					assert.Equal(collect, http.StatusOK, resp.StatusCode)
				}, time.Second*10, time.Second)
			}
		})
	}
}

// TestOTelManager_PortConflict test verifies that the collector restarts and tries new ports if it encounters a port
// conflict.
func TestOTelManager_PortConflict(t *testing.T) {
	// switch the net.Listen implementation with one that returns test listeners that ignore the Close call the first
	// two times
	var timesCalled int
	var mx sync.Mutex
	netListen = func(network string, address string) (net.Listener, error) {
		mx.Lock()
		defer mx.Unlock()
		l, err := (&net.ListenConfig{}).Listen(t.Context(), network, address)
		if err != nil {
			return nil, err
		}
		if timesCalled < 2 {
			// only actually close the listener after test completion, freeing the port
			t.Cleanup(func() {
				assert.NoError(t, l.Close())
			})
			// this listener won't free the port even after Close is called, leading to port binding conflicts later
			// in the test
			l = &fakeCloseListener{inner: l}
		}
		timesCalled++
		return l, err
	}
	t.Cleanup(func() {
		netListen = net.Listen
	})

	wd, erWd := os.Getwd()
	require.NoError(t, erWd, "cannot get working directory")

	testBinary := filepath.Join(wd, "testing", "testing")
	require.FileExists(t, testBinary, "testing binary not found")

	const waitTimeForStop = 30 * time.Second

	base, obs := loggertest.New("base")
	l := base.Named("otel-manager")
	ctx := t.Context()

	t.Cleanup(func() {
		if t.Failed() {
			for _, log := range obs.All() {
				t.Logf("%+v", log)
			}
		}
	})

	// the execution mode passed here is overridden below so it is irrelevant
	m, err := NewOTelManager(
		l,
<<<<<<< HEAD
		logp.DebugLevel,
		base, SubprocessExecutionMode,
		nil,
		nil,
=======
		logp.InfoLevel,
		base,
		&info.AgentInfo{},
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
		nil,
		waitTimeForStop,
	)
	require.NoError(t, err, "could not create otel manager")
	executionMode, err := newSubprocessExecution(logp.DebugLevel, testBinary, strings.TrimPrefix(m.healthCheckExtID, "extension:healthcheckv2/"), 0, 0)
	require.NoError(t, err, "could not create subprocess execution mode")
	m.execution = executionMode

	go func() {
		err := m.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled, "otel manager should be cancelled")
	}()

	go func() {
		for {
			select {
			case <-m.Errors(): //nolint:errcheck // errors are ignored in this test
			case <-m.WatchComponents(): // ensure we receive component updates
			case <-ctx.Done():
				return
			}
		}
	}()

	cfg := confmap.NewFromStringMap(testConfig)
	cfg.Delete("service::telemetry::metrics::level") // change this to default

	// no retries, collector is not running
	assert.Equal(t, uint32(0), m.recoveryRetries.Load())

<<<<<<< HEAD
	m.Update(cfg, nil)
=======
	m.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

	// wait until status reflects the config update
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		select {
		case collectorStatus := <-m.WatchCollector():
			require.NotNil(collect, collectorStatus, "collector status should not be nil")
			assert.Equal(collect, componentstatus.StatusOK, collectorStatus.Status())
			assert.NotEmpty(collect, collectorStatus.ComponentStatusMap)
		case <-ctx.Done():
			require.NoError(collect, ctx.Err())
		}
	}, time.Second*10, time.Second)

	// collector must have retried exactly once
	assert.Equal(t, uint32(1), m.recoveryRetries.Load())
}

// statusToYaml converts the status.AggregateStatus to a YAML string representation.
func statusToYaml(s *status.AggregateStatus) string {
	printable := toSerializableStatus(s)
	yamlBytes, _ := yaml.Marshal(printable)
	return string(yamlBytes)
}

type serializableStatus struct {
	Status             string
	Error              error
	Timestamp          time.Time
	ComponentStatusMap map[string]serializableStatus
}

// converts the status.AggregateStatus to a serializable form. The normal status is structured in a way where
// serialization based on reflection doesn't give the right result.
func toSerializableStatus(s *status.AggregateStatus) *serializableStatus {
	if s == nil {
		return nil
	}

	outputComponentStatusMap := make(map[string]serializableStatus, len(s.ComponentStatusMap))
	for k, v := range s.ComponentStatusMap {
		outputComponentStatusMap[k] = *toSerializableStatus(v)
	}
	outputStruct := &serializableStatus{
		Status:             s.Status().String(),
		Error:              s.Err(),
		Timestamp:          s.Timestamp(),
		ComponentStatusMap: outputComponentStatusMap,
	}
	return outputStruct
}

// Mock function for BeatMonitoringConfigGetter
func mockBeatMonitoringConfigGetter(unitID, binary string) map[string]any {
	return map[string]any{"test": "config"}
}

// Helper function to create test logger
func newTestLogger() *logger.Logger {
	l, _ := loggertest.New("test")
	return l
}

func TestOTelManager_buildMergedConfig(t *testing.T) {
	// Common parameters used across all test cases
	commonAgentInfo := &info.AgentInfo{}
	commonBeatMonitoringConfigGetter := mockBeatMonitoringConfigGetter
	testComp := testComponent("test-component")

	tests := []struct {
		name                string
		collectorCfg        *confmap.Conf
		components          []component.Component
		expectedKeys        []string
		expectedErrorString string
	}{
		{
			name:         "nil config returns nil",
			collectorCfg: nil,
			components:   nil,
		},
		{
			name:         "empty config returns empty config",
			collectorCfg: nil,
			components:   nil,
			expectedKeys: []string{},
		},
		{
			name:         "collector config only",
			collectorCfg: confmap.NewFromStringMap(testConfig),
			components:   nil,
			expectedKeys: []string{"receivers", "exporters", "service", "processors"},
		},
		{
			name:         "components only",
			collectorCfg: nil,
			components:   []component.Component{testComp},
			expectedKeys: []string{"receivers", "exporters", "service"},
		},
		{
			name:         "both collector config and components",
			collectorCfg: confmap.NewFromStringMap(testConfig),
			components:   []component.Component{testComp},
			expectedKeys: []string{"receivers", "exporters", "service", "processors"},
		},
		{
			name:         "component config generation error",
			collectorCfg: nil,
			components: []component.Component{{
				ID:         "test-component",
				InputType:  "filestream",    // Supported input type
				OutputType: "elasticsearch", // Supported output type
				// Missing InputSpec which should cause an error during config generation
			}},
			expectedErrorString: "failed to generate otel config: unknown otel receiver type for input type: filestream",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
<<<<<<< HEAD
			cfgUpdate := configUpdate{
				collectorCfg: tt.collectorCfg,
				components:   tt.components,
			}
			result, err := buildMergedConfig(cfgUpdate, commonAgentInfo, commonBeatMonitoringConfigGetter, logptest.NewTestingLogger(t, ""))
=======
			cfgUpdate := ConfigUpdate{
				CollectorConfig: tt.collectorCfg,
				Components:      tt.components,
				AgentLogLevel:   configUpdateLevel,
			}
			mgr := &OTelManager{
				healthCheckExtComponentID: "healthcheckv2/test-uuid",
				collectorMetricsPort:      8888,
			}
			result, err := mgr.buildMergedConfig(cfgUpdate, commonAgentInfo, logptest.NewTestingLogger(t, ""))
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

			if tt.expectedErrorString != "" {
				assert.Error(t, err)
				assert.Equal(t, tt.expectedErrorString, err.Error())
				assert.Nil(t, result)
				return
			}

			assert.NoError(t, err)

			if len(tt.expectedKeys) == 0 {
				assert.Nil(t, result)
				return
			}

			require.NotNil(t, result)
			for _, key := range tt.expectedKeys {
				assert.True(t, result.IsSet(key), "Expected key %s to be set", key)
			}
		})
	}
}

// TestBuildMergedConfigPreservesComponentExtensions verifies that
// service::extensions from the component-generated config are not lost when
// the user-supplied collector config also defines service::extensions.
// This is the regression test for the merge-list-overwrite bug described in
// https://github.com/elastic/elastic-agent/issues/13610.
func TestBuildMergedConfigPreservesComponentExtensions(t *testing.T) {
	// Set a temp top path so injectDiagnosticsExtension can compute a valid
	// socket path without side-effects on the real paths.
	topPath := paths.Top()
	tempTopPath := t.TempDir()
	paths.SetTop(tempTopPath)
	t.Cleanup(func() { paths.SetTop(topPath) })

	agentInfo := &info.AgentInfo{}
	monitoringGetter := translate.BeatMonitoringConfigGetter(func(_, _ string) map[string]any { return nil })

	// Component with elasticsearch output: translate.GetOtelConfig always
	// generates a beatsauth extension for elasticsearch outputs.
	fileStreamInputConfig := map[string]any{
		"id":         "test",
		"use_output": "default",
		"streams": []any{
			map[string]any{
				"id": "test-1",
				"data_stream": map[string]any{
					"dataset": "generic-1",
				},
				"paths": []any{"/var/log/*.log"},
			},
		},
	}
	esOutputConfig := map[string]any{
		"type":     "elasticsearch",
		"hosts":    []any{"localhost:9200"},
		"username": "elastic",
		"password": "password",
		"preset":   "balanced",
	}
	comp := component.Component{
		ID:             "filestream-default",
		InputType:      "filestream",
		OutputType:     "elasticsearch",
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec: &component.InputRuntimeSpec{
			BinaryName: "agentbeat",
			Spec: component.InputSpec{
				Command: &component.CommandSpec{
					Args: []string{"filebeat"},
				},
			},
		},
		Units: []component.Unit{
			{
				ID:     "filestream-unit",
				Type:   client.UnitTypeInput,
				Config: component.MustExpectedConfig(fileStreamInputConfig),
			},
			{
				ID:     "filestream-default",
				Type:   client.UnitTypeOutput,
				Config: component.MustExpectedConfig(esOutputConfig),
			},
		},
	}

	// User-supplied collector config that defines its own service::extensions.
	collectorCfg := confmap.NewFromStringMap(map[string]any{
		"extensions": map[string]any{
			"user_extension": map[string]any{},
		},
		"receivers": map[string]any{
			"nop": map[string]any{},
		},
		"exporters": map[string]any{
			"nop": map[string]any{},
		},
		"service": map[string]any{
			"extensions": []any{"user_extension"},
			"pipelines": map[string]any{
				"logs": map[string]any{
					"receivers": []any{"nop"},
					"exporters": []any{"nop"},
				},
			},
		},
	})

	cfgUpdate := ConfigUpdate{
		CollectorConfig: collectorCfg,
		Components:      []component.Component{comp},
	}

<<<<<<< HEAD
	result, err := buildMergedConfig(cfgUpdate, agentInfo, monitoringGetter, logp.NewNopLogger())
=======
	result, err := m.buildMergedConfig(cfgUpdate, agentInfo, logp.NewNopLogger())
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
	require.NoError(t, err)
	require.NotNil(t, result)

	list, err := serviceExtensionsList(result)
	require.NoError(t, err)
	require.NotNil(t, list, "service::extensions must be set in the merged config")

	// The component-generated beatsauth extension must survive the merge.
	assert.Contains(t, list, "beatsauth/_agent-component/default",
		"component-generated beatsauth extension must be present in merged service::extensions")

	// The user-supplied extension must also be present.
	assert.Contains(t, list, "user_extension",
		"user-supplied extension must be present in merged service::extensions")
}

// TestBuildMergedConfigCollectorOnlyExtensions verifies that when there are no
// components (and therefore no component-generated extensions), the collector
// config extensions are still preserved in the merged output.
func TestBuildMergedConfigCollectorOnlyExtensions(t *testing.T) {
	topPath := paths.Top()
	tempTopPath := t.TempDir()
	paths.SetTop(tempTopPath)
	t.Cleanup(func() { paths.SetTop(topPath) })

	collectorCfg := confmap.NewFromStringMap(map[string]any{
		"extensions": map[string]any{
			"user_extension": map[string]any{},
		},
		"receivers": map[string]any{
			"nop": map[string]any{},
		},
		"exporters": map[string]any{
			"nop": map[string]any{},
		},
		"service": map[string]any{
			"extensions": []any{"user_extension"},
			"pipelines": map[string]any{
				"logs": map[string]any{
					"receivers": []any{"nop"},
					"exporters": []any{"nop"},
				},
			},
		},
	})

	cfgUpdate := ConfigUpdate{
		CollectorConfig: collectorCfg,
		// No Components: componentOtelCfg will be nil.
	}

<<<<<<< HEAD
	result, err := buildMergedConfig(cfgUpdate, &info.AgentInfo{}, nil, logp.NewNopLogger())
=======
	result, err := m.buildMergedConfig(cfgUpdate, &info.AgentInfo{}, logp.NewNopLogger())
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
	require.NoError(t, err)
	require.NotNil(t, result)

	list, err := serviceExtensionsList(result)
	require.NoError(t, err)
	require.NotNil(t, list)
	assert.Contains(t, list, "user_extension",
		"collector-config extension must be present in merged service::extensions")
}

func TestOTelManager_handleOtelStatusUpdate(t *testing.T) {
	// Common test component used across test cases
	testComp := testComponent("test-component")

	tests := []struct {
		name                    string
		components              []component.Component
		inputStatus             *status.AggregateStatus
		expectedErrorString     string
		expectedCollectorStatus *status.AggregateStatus
		expectedComponentStates []runtime.ComponentComponentState
	}{
		{
			name:       "successful status update with component states",
			components: []component.Component{testComp},
			inputStatus: &status.AggregateStatus{
				Event: componentstatus.NewEvent(componentstatus.StatusOK),
				ComponentStatusMap: map[string]*status.AggregateStatus{
					// This represents a pipeline for our component (with OtelNamePrefix)
					"pipeline:logs/_agent-component/test-component": {
						Event: componentstatus.NewEvent(componentstatus.StatusOK),
						ComponentStatusMap: map[string]*status.AggregateStatus{
							"receiver:filebeat/_agent-component/test-component": {
								Event: componentstatus.NewEvent(componentstatus.StatusOK),
							},
							"exporter:elasticsearch/_agent-component/test-component": {
								Event: componentstatus.NewEvent(componentstatus.StatusOK),
							},
						},
					},
					// This represents a regular collector pipeline (should remain after cleaning)
					"pipeline:logs": {
						Event: componentstatus.NewEvent(componentstatus.StatusOK),
					},
					"extensions": {
						Event: componentstatus.NewEvent(componentstatus.StatusOK),
						ComponentStatusMap: map[string]*status.AggregateStatus{
							"extension:beatsauth/test": {
								Event: componentstatus.NewEvent(componentstatus.StatusOK),
							},
							"extension:elastic_diagnostics/test": {
								Event: componentstatus.NewEvent(componentstatus.StatusOK),
							},
							"extension:healthcheckv2/uuid": {
								Event: componentstatus.NewEvent(componentstatus.StatusOK),
							},
						},
					},
				},
			},
			expectedCollectorStatus: &status.AggregateStatus{
				Event: componentstatus.NewEvent(componentstatus.StatusOK),
				ComponentStatusMap: map[string]*status.AggregateStatus{
					// This represents a regular collector pipeline (should remain after cleaning)
					"pipeline:logs": {
						Event: componentstatus.NewEvent(componentstatus.StatusOK),
					},
				},
			},
			expectedComponentStates: []runtime.ComponentComponentState{
				{
					Component: testComp,
					State: runtime.ComponentState{
						State:   client.UnitStateHealthy,
						Message: "Healthy",
						Units: map[runtime.ComponentUnitKey]runtime.ComponentUnitState{
							runtime.ComponentUnitKey{
								UnitID:   "filestream-unit",
								UnitType: client.UnitTypeInput,
							}: {
								State:   client.UnitStateHealthy,
								Message: "Healthy",
								Payload: map[string]any{
									"streams": map[string]map[string]string{
										"test-1": {
											"error":  "",
											"status": client.UnitStateHealthy.String(),
										},
										"test-2": {
											"error":  "",
											"status": client.UnitStateHealthy.String(),
										},
									},
								},
							},
							runtime.ComponentUnitKey{
								UnitID:   "filestream-default",
								UnitType: client.UnitTypeOutput,
							}: {
								State:   client.UnitStateHealthy,
								Message: "Healthy",
							},
						},
						VersionInfo: runtime.ComponentVersionInfo{
							Name: translate.OtelComponentName,
							Meta: map[string]string{
								"build_time": version.BuildTime().String(),
								"commit":     version.Commit(),
							},
							BuildHash: version.Commit(),
						},
					},
				},
			},
		},
		{
			name:                    "handles nil otel status",
			components:              []component.Component{},
			inputStatus:             nil,
			expectedCollectorStatus: nil,
			expectedComponentStates: nil,
		},
		{
			name:       "handles empty components list",
			components: []component.Component{},
			inputStatus: &status.AggregateStatus{
				Event: componentstatus.NewEvent(componentstatus.StatusOK),
			},
			expectedErrorString: "",
			expectedCollectorStatus: &status.AggregateStatus{
				Event: componentstatus.NewEvent(componentstatus.StatusOK),
			},
			expectedComponentStates: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &OTelManager{
				logger:                 newTestLogger(),
				components:             tt.components,
				healthCheckExtID:       "extension:healthcheckv2/uuid",
				currentComponentStates: make(map[string]runtime.ComponentComponentState),
			}

			componentStates, err := mgr.handleOtelStatusUpdate(tt.inputStatus)

			// Verify error expectation
			if tt.expectedErrorString != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.expectedErrorString)
				return
			}

			require.NoError(t, err)

			// Compare component states
			assert.Equal(t, tt.expectedComponentStates, componentStates)

			// Compare collector status
			assertOtelStatusesEqualIgnoringTimestamps(t, tt.expectedCollectorStatus, mgr.currentCollectorStatus)
		})
	}
}

func TestOTelManager_processComponentStates(t *testing.T) {
	tests := []struct {
		name                       string
		currentComponentStates     map[string]runtime.ComponentComponentState
		inputComponentStates       []runtime.ComponentComponentState
		expectedOutputStates       []runtime.ComponentComponentState
		expectedCurrentStatesAfter map[string]runtime.ComponentComponentState
	}{
		{
			name:                       "empty input and current states",
			currentComponentStates:     map[string]runtime.ComponentComponentState{},
			inputComponentStates:       []runtime.ComponentComponentState{},
			expectedOutputStates:       []runtime.ComponentComponentState{},
			expectedCurrentStatesAfter: map[string]runtime.ComponentComponentState{},
		},
		{
			name:                   "new component state added",
			currentComponentStates: map[string]runtime.ComponentComponentState{},
			inputComponentStates: []runtime.ComponentComponentState{
				{
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
			expectedOutputStates: []runtime.ComponentComponentState{
				{
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
			expectedCurrentStatesAfter: map[string]runtime.ComponentComponentState{
				"comp1": {
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
		},
		{
			name: "component removed from config generates STOPPED state",
			currentComponentStates: map[string]runtime.ComponentComponentState{
				"comp1": {
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
			inputComponentStates: []runtime.ComponentComponentState{},
			expectedOutputStates: []runtime.ComponentComponentState{
				{
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateStopped},
				},
			},
			expectedCurrentStatesAfter: map[string]runtime.ComponentComponentState{},
		},
		{
			name: "component stopped removes from current states",
			currentComponentStates: map[string]runtime.ComponentComponentState{
				"comp1": {
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
			inputComponentStates: []runtime.ComponentComponentState{
				{
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateStopped},
				},
			},
			expectedOutputStates: []runtime.ComponentComponentState{
				{
					Component: component.Component{ID: "comp1"},
					State:     runtime.ComponentState{State: client.UnitStateStopped},
				},
			},
			expectedCurrentStatesAfter: map[string]runtime.ComponentComponentState{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := &OTelManager{
				logger:                 newTestLogger(),
				currentComponentStates: tt.currentComponentStates,
			}

			result := mgr.processComponentStates(tt.inputComponentStates)

			assert.ElementsMatch(t, tt.expectedOutputStates, result)
			assert.Equal(t, tt.expectedCurrentStatesAfter, mgr.currentComponentStates)
		})
	}
}

func TestOTelManagerHostnameUpdate(t *testing.T) {
	setTestTopPath(t)
	for _, tc := range []struct {
		name       string
		output     string
		wantReload bool
	}{
		{"monitoring events include the hostname", componentmonitoring.MonitoringOutput, true},
		{"file-only metrics omit the hostname", "default", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			execution := &mockExecution{collectorStarted: make(chan struct{}, 1), configUpdated: make(chan struct{}, 1)}
			factory := func(string, string, int) (collectorExecution, error) { return execution, nil }
			log := logp.NewNopLogger()
			mgr, err := NewOTelManager(log, logp.InfoLevel, log, &info.AgentInfo{}, nil, time.Second, factory, true)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = mgr.Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			comp := testComponent("test")
			comp.OutputName = tc.output
			update := ConfigUpdate{
				Components:       []component.Component{comp},
				MonitoringConfig: &config.MonitoringConfig{Enabled: true, MonitorMetrics: true, MetricsPeriod: time.Minute},
				AgentLogLevel:    logp.InfoLevel,
				Hostname:         "host",
			}
			mgr.Update(update)
			select {
			case <-execution.collectorStarted:
			case <-ctx.Done():
				t.Fatal("timed out waiting for the collector to start")
			}
			const hostnameKey = "connectors::elasticmonitoringconnector/_agent-component/internal-telemetry-monitoring::event_template::host::hostname"
			if tc.wantReload {
				require.Equal(t, update.Hostname, execution.cfg.Get(hostnameKey))
			}

			update.Hostname = "host.example.com"
			mgr.Update(update)
			select {
			case <-execution.configUpdated:
				require.True(t, tc.wantReload, "unexpected collector reload")
				require.Equal(t, update.Hostname, execution.cfg.Get(hostnameKey))
			case <-execution.forceFetchStatus:
				require.False(t, tc.wantReload, "manager skipped a hostname change")
			case <-ctx.Done():
				t.Fatal("timed out waiting for the manager to process the rename")
			}
		})
	}
}

// TestOTelManagerEndToEnd tests the full lifecycle of the OTelManager including configuration updates, status updates,
// and error handling. This test only uses synthetic errors and statuses, and the mock execution used doesn't behave
// exactly like the real executions.
func TestOTelManagerEndToEnd(t *testing.T) {
	// Setup test logger and dependencies
	testLogger, _ := loggertest.New("test")
	agentInfo := &info.AgentInfo{}
	beatMonitoringConfigGetter := mockBeatMonitoringConfigGetter
	collectorStarted := make(chan struct{})

	execution := &mockExecution{
		collectorStarted: collectorStarted,
	}

	// Create manager with test dependencies
	mgr := OTelManager{
		logger:                     testLogger,
		baseLogger:                 testLogger,
		errCh:                      make(chan error, 1), // holds at most one error
		updateCh:                   make(chan configUpdate, 1),
		collectorStatusCh:          make(chan *status.AggregateStatus, 1),
		componentStateCh:           make(chan []runtime.ComponentComponentState, 5),
		doneChan:                   make(chan struct{}),
		recoveryTimer:              newRestarterNoop(),
		execution:                  execution,
		agentInfo:                  agentInfo,
		beatMonitoringConfigGetter: beatMonitoringConfigGetter,
		collectorRunErr:            make(chan error),
	}
<<<<<<< HEAD
=======
	mgr, err := NewOTelManager(
		testLogger,
		logp.InfoLevel,
		testLogger,
		agentInfo,
		nil,
		time.Second,
		mockFactory,
		true,
	)
	require.NoError(t, err)
	mgr.recoveryTimer = newRestarterNoop()
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

	// Start manager in a goroutine
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*5)
	defer cancel()

	go func() {
		err := mgr.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled)
	}()

	collectorCfg := confmap.NewFromStringMap(map[string]interface{}{
		"receivers": map[string]interface{}{
			"nop": map[string]interface{}{},
		},
		"exporters": map[string]interface{}{"nop": map[string]interface{}{}},
		"service": map[string]interface{}{
			"pipelines": map[string]interface{}{
				"metrics": map[string]interface{}{
					"receivers": []string{"nop"},
					"exporters": []string{"nop"},
				},
			},
		},
	})

	testComp := testComponent("test")
	components := []component.Component{testComp}

	t.Run("collector config is passed down to the collector execution", func(t *testing.T) {
<<<<<<< HEAD
		mgr.Update(collectorCfg, nil)
=======
		logpLevel := logp.InfoLevel
		mgr.Update(ConfigUpdate{CollectorConfig: collectorCfg, AgentLogLevel: logpLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
		select {
		case <-collectorStarted:
		case <-ctx.Done():
			t.Fatal("timeout waiting for collector config update")
		}

		expectedCfg := confmap.NewFromStringMap(collectorCfg.ToStringMap())
		assert.NoError(t, addCollectorMetricsReader(expectedCfg))
		assert.NoError(t, injectDiagnosticsExtension(expectedCfg))
		assert.Equal(t, expectedCfg, execution.cfg)
	})

	t.Run("collector status is passed up to the component manager", func(t *testing.T) {
		otelStatus := &status.AggregateStatus{
			Event: componentstatus.NewEvent(componentstatus.StatusOK),
		}

		select {
		case <-ctx.Done():
			t.Fatal("timeout waiting for collector status update")
		case execution.statusCh <- otelStatus:
		}

		componentStates, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchComponents(), mgr.Errors())
		require.NoError(t, err)
		assert.Empty(t, componentStates)
		collectorStatus, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchCollector(), mgr.Errors())
		require.NoError(t, err)
		assert.Equal(t, otelStatus, collectorStatus)
	})

	t.Run("component config is passed down to the otel manager", func(t *testing.T) {
<<<<<<< HEAD
		mgr.Update(collectorCfg, components)
=======
		mgr.Update(ConfigUpdate{CollectorConfig: collectorCfg, AgentLogLevel: logp.InfoLevel, Components: components})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
		select {
		case <-collectorStarted:
		case <-ctx.Done():
			t.Fatal("timeout waiting for collector config update")
		}
		cfg := execution.cfg
		require.NotNil(t, cfg)
		receivers, err := cfg.Sub("receivers")
		require.NoError(t, err)
		require.NotNil(t, receivers)
		assert.True(t, receivers.IsSet("nop"))
		assert.True(t, receivers.IsSet("filebeatreceiver/_agent-component/test"))
	})

	t.Run("empty collector config leaves the component config running", func(t *testing.T) {
<<<<<<< HEAD
		mgr.Update(nil, components)
=======
		mgr.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel, Components: components})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
		select {
		case <-collectorStarted:
		case <-ctx.Done():
			t.Fatal("timeout waiting for collector config update")
		}
		cfg := execution.cfg
		require.NotNil(t, cfg)
		receivers, err := cfg.Sub("receivers")
		require.NoError(t, err)
		require.NotNil(t, receivers)
		assert.False(t, receivers.IsSet("nop"))
		assert.True(t, receivers.IsSet("filebeatreceiver/_agent-component/test"))
	})

	t.Run("collector status with components is passed up to the component manager", func(t *testing.T) {
		otelStatus := &status.AggregateStatus{
			Event: componentstatus.NewEvent(componentstatus.StatusOK),
			ComponentStatusMap: map[string]*status.AggregateStatus{
				// This represents a pipeline for our component (with OtelNamePrefix)
				"pipeline:logs/_agent-component/test": {
					Event: componentstatus.NewEvent(componentstatus.StatusOK),
					ComponentStatusMap: map[string]*status.AggregateStatus{
						"receiver:filebeatreceiver/_agent-component/test": {
							Event: componentstatus.NewEvent(componentstatus.StatusOK),
						},
						"exporter:elasticsearch/_agent-component/test": {
							Event: componentstatus.NewEvent(componentstatus.StatusOK),
						},
					},
				},
			},
		}

		select {
		case <-ctx.Done():
			t.Fatal("timeout waiting for collector status update")
		case execution.statusCh <- otelStatus:
		}

		assert.EventuallyWithT(t, func(collect *assert.CollectT) {
			componentState, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchComponents(), mgr.Errors())
			require.NoError(collect, err)
			require.NotNil(collect, componentState)
			require.Len(collect, componentState, 1)
			assert.Equal(collect, componentState[0].Component, testComp)

			collectorStatus, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchCollector(), mgr.Errors())
			require.NoError(collect, err)
			require.NotNil(collect, collectorStatus)
			assert.Len(collect, collectorStatus.ComponentStatusMap, 0)
		}, time.Second*5, time.Millisecond)
	})

	t.Run("collector execution error is passed as status not error", func(t *testing.T) {
		collectorErr := errors.New("collector error")

		var err error
		var aggStatus *status.AggregateStatus
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case aggStatus = <-mgr.WatchCollector():
				case <-mgr.WatchComponents():
					// don't block (ignored for test)
				case e := <-mgr.Errors():
					err = e
					if err != nil {
						// only return if real error (nil is just clearing the error state)
						return
					}
				case <-time.After(time.Second):
					// didn't get an error (good!)
					return
				}
			}
		}()

		select {
		case <-ctx.Done():
			t.Fatal("timeout waiting for collector status update")
		case execution.errCh <- collectorErr:
		}
		wg.Wait()

		// should not come in as an error
		require.Nil(t, err, "got unexpected error from the collector execution")

		// should have a fatal error in status
		require.NotNil(t, aggStatus)
		assert.Equal(t, aggStatus.Status(), componentstatus.StatusFatalError)
	})
<<<<<<< HEAD
=======

	assert.Equal(t, 1, execution.collectorStartCount)
}

// TestOTelManager_RestartOnLogLevelChange verifies that the collector subprocess is restarted
// when the effective log level changes. This is necessary because the manager wraps the collector's
// stdout/stderr in log writers configured at a specific level, and those cannot be changed at runtime.
func TestOTelManager_RestartOnLogLevelChange(t *testing.T) {
	testLogger, _ := loggertest.New("test")
	collectorStarted := make(chan struct{}, 5)

	execution := &mockExecution{
		collectorStarted: collectorStarted,
	}

	mockFactory := func(string, string, int) (collectorExecution, error) {
		return execution, nil
	}
	mgr, err := NewOTelManager(testLogger, logp.InfoLevel, testLogger, &info.AgentInfo{}, nil, time.Second, mockFactory, true)
	require.NoError(t, err)
	mgr.recoveryTimer = newRestarterNoop()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	go func() {
		err := mgr.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled)
	}()

	// Drain status channels to prevent blocking the run loop.
	go func() {
		for {
			select {
			case <-mgr.WatchCollector():
			case <-mgr.WatchComponents():
			case <-mgr.Errors(): //nolint:errcheck // errors are ignored in this test
			case <-ctx.Done():
				return
			}
		}
	}()

	// Start the collector with InfoLevel. The config doesn't include a log level,
	// so the effective collector log level comes from the agent log level parameter.
	cfg := confmap.NewFromStringMap(testConfigNoLogLevel)
	mgr.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.InfoLevel})

	select {
	case <-collectorStarted:
	case <-ctx.Done():
		t.Fatal("timeout waiting for initial collector start")
	}

	// Send the same config but with a different agent log level.
	// The collector must be restarted because the stdout/stderr log writers
	// are created at startup with a specific level and cannot be reconfigured.
	mgr.Update(ConfigUpdate{CollectorConfig: cfg, AgentLogLevel: logp.DebugLevel})

	select {
	case <-collectorStarted:
		// Collector was restarted with the new log level.
	case <-time.After(5 * time.Second):
		t.Fatal("expected collector to be restarted after log level change, but it was not")
	}
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
}

// TestOTelManager_CollectorRunErrWithNilConfig verifies that the manager does not panic when a
// non-nil error arrives on collectorRunErr while mergedCollectorCfg is nil. This can happen when
// the collector process reports an error after its configuration has been cleared.
func TestOTelManager_CollectorRunErrWithNilConfig(t *testing.T) {
	testLogger, obs := loggertest.New("otel-manager")

	mgr := OTelManager{
		logger:            testLogger,
		baseLogger:        testLogger,
		errCh:             make(chan error, 1),
		updateCh:          make(chan configUpdate, 1),
		collectorStatusCh: make(chan *status.AggregateStatus, 1),
		componentStateCh:  make(chan []runtime.ComponentComponentState, 5),
		doneChan:          make(chan struct{}),
		recoveryTimer:     newRestarterNoop(),
		execution:         &mockExecution{},
		agentInfo:         &info.AgentInfo{},
		collectorRunErr:   make(chan error, 1),
		stopTimeout:       time.Second,
	}
<<<<<<< HEAD
=======
	mgr, err := NewOTelManager(
		managerLogger,
		logp.InfoLevel,
		collectorLogger,
		&info.AgentInfo{},
		nil,
		time.Second,
		mockFactory,
		true,
	)
	require.NoError(t, err)
	mgr.recoveryTimer = newRestarterNoop()
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Send a non-nil, non-context.Canceled error while mergedCollectorCfg is nil.
	// This exercises the else branch of the collectorRunErr case in Run(), which
	// calls reportStartupErr → otelConfigToStatus with a nil config.
	runErr := errors.New("collector crashed")
	mgr.collectorRunErr <- runErr
	go func() {
		select {
		case s := <-mgr.WatchCollector():
			if s == nil {
				cancel()
			}
		case <-ctx.Done():
		}
	}()

	assert.NotPanics(t, func() {
		// Run will process the collectorRunErr, then block on the select.
		// Cancel the context so it exits after handling the error.
		err := mgr.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled)
	})
	expectedLogMessage := fmt.Sprintf("otel collector shut down with error: %v", runErr)
	warnMessages := obs.FilterMessage(expectedLogMessage)
	require.Equal(t, 1, warnMessages.Len())
}

// TestManagerAlwaysEmitsStoppedStatesForComponents checks that the manager always emits a STOPPED state for a component
// at least once, even if we're slow to retrieve the state. This is part of the contract with the coordinator.
func TestManagerAlwaysEmitsStoppedStatesForComponents(t *testing.T) {
	// Setup test logger and dependencies
	testLogger, _ := loggertest.New("test")
	agentInfo := &info.AgentInfo{}
	beatMonitoringConfigGetter := mockBeatMonitoringConfigGetter
	collectorStarted := make(chan struct{})

	execution := &mockExecution{
		collectorStarted: collectorStarted,
	}

	// Create manager with test dependencies
	mgr, err := NewOTelManager(
		testLogger,
		logp.DebugLevel,
		testLogger,
<<<<<<< HEAD
		SubprocessExecutionMode, // irrelevant, we'll override it
		agentInfo,
=======
		&info.AgentInfo{},
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
		nil,
		beatMonitoringConfigGetter,
		time.Second,
	)
	require.NoError(t, err)
	mgr.recoveryTimer = newRestarterNoop()
	mgr.execution = execution

	// Start manager in a goroutine
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*5)
	defer cancel()

	go func() {
		err := mgr.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled)
	}()

	testComp := testComponent("test")
	components := []component.Component{testComp}
	otelStatus := &status.AggregateStatus{
		Event: componentstatus.NewEvent(componentstatus.StatusOK),
		ComponentStatusMap: map[string]*status.AggregateStatus{
			// This represents a pipeline for our component (with OtelNamePrefix)
			"pipeline:logs/_agent-component/test": {
				Event: componentstatus.NewEvent(componentstatus.StatusOK),
				ComponentStatusMap: map[string]*status.AggregateStatus{
					"receiver:filebeatreceiver/_agent-component/test": {
						Event: componentstatus.NewEvent(componentstatus.StatusOK),
					},
					"exporter:elasticsearch/_agent-component/test": {
						Event: componentstatus.NewEvent(componentstatus.StatusOK),
					},
				},
			},
		},
	}
	// start the collector by giving it a mock config
<<<<<<< HEAD
	mgr.Update(nil, components)
=======
	mgr.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel, Components: components})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
	select {
	case <-ctx.Done():
		t.Fatal("timeout waiting for collector status update")
	case <-execution.collectorStarted:
	}

	// send the status from the execution
	select {
	case <-ctx.Done():
		t.Fatal("timeout waiting for collector status update")
	case execution.statusCh <- otelStatus:
	}

	// verify we get the component running state from the manager
	componentStates, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchComponents(), mgr.Errors())
	require.NoError(t, err)
	require.NotNil(t, componentStates)
	require.Len(t, componentStates, 1)
	componentState := componentStates[0]
	assert.Equal(t, componentState.State.State, client.UnitStateHealthy)

	// stop the component by sending a nil config
<<<<<<< HEAD
	mgr.Update(nil, nil)
=======
	mgr.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

	// then send a nil status, indicating the collector is not running the component anymore
	// do this a few times to see if the STOPPED state isn't lost along the way
	for range 3 {
		reportCollectorStatus(ctx, execution.statusCh, nil)
		time.Sleep(time.Millisecond * 100) //  TODO: Replace this with synctest after we upgrade to Go 1.25
	}

	// verify that we get a STOPPED state for the component
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		componentStates, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchComponents(), mgr.Errors())
		require.NoError(collect, err)
		require.NotNil(collect, componentStates)
		require.Len(collect, componentStates, 1)
		componentState := componentStates[0]
		assert.Equal(collect, componentState.State.State, client.UnitStateStopped)
	}, time.Second*5, time.Millisecond)
}

func TestManagerEmitsStartingStatesWhenHealthcheckIsUnavailable(t *testing.T) {
	testLogger, _ := loggertest.New("test")
	agentInfo := &info.AgentInfo{}
	beatMonitoringConfigGetter := mockBeatMonitoringConfigGetter
	collectorStarted := make(chan struct{})

	execution := &mockExecution{
		collectorStarted: collectorStarted,
	}

	// Create manager with test dependencies
	mgr, err := NewOTelManager(
		testLogger,
		logp.DebugLevel,
		testLogger,
		SubprocessExecutionMode, // irrelevant, we'll override it
		agentInfo,
		nil,
		beatMonitoringConfigGetter,
		time.Second,
	)
	require.NoError(t, err)
	mgr.recoveryTimer = newRestarterNoop()
	mgr.execution = execution

	// Start manager in a goroutine
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute*5)
	defer cancel()

	go func() {
		err := mgr.Run(ctx)
		assert.ErrorIs(t, err, context.Canceled)
	}()

	testComp := testComponent("test")
	components := []component.Component{testComp}
	otelStatus := &status.AggregateStatus{
		Event: componentstatus.NewEvent(componentstatus.StatusStarting),
	}
	// start the collector by giving it a mock config
<<<<<<< HEAD
	mgr.Update(nil, components)
=======
	mgr.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel, Components: components})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
	select {
	case <-ctx.Done():
		t.Fatal("timeout waiting for collector status update")
	case <-execution.collectorStarted:
	}

	// send the status from the execution
	select {
	case <-ctx.Done():
		t.Fatal("timeout waiting for collector status update")
	case execution.statusCh <- otelStatus:
	}

	// verify we get the component Starting state from the manager
	componentStates, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchComponents(), mgr.Errors())
	require.NoError(t, err)
	require.NotNil(t, componentStates)
	require.Len(t, componentStates, 1)
	componentState := componentStates[0]
	assert.Equal(t, componentState.State.State, client.UnitStateStarting)
	assert.Equal(t, componentState.State.Message, "STARTING")

	// stop the component by sending a nil config
<<<<<<< HEAD
	mgr.Update(nil, nil)
=======
	mgr.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel})
>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))

	// then send a nil status, indicating the collector is not running the component anymore
	// do this a few times to see if the STOPPED state isn't lost along the way
	for range 3 {
		reportCollectorStatus(ctx, execution.statusCh, nil)
		time.Sleep(time.Millisecond * 100) //  TODO: Replace this with synctest after we upgrade to Go 1.25
	}

	// verify that we get a STOPPED state for the component
	assert.EventuallyWithT(t, func(collect *assert.CollectT) {
		componentStates, err := getFromChannelOrErrorWithContext(t, ctx, mgr.WatchComponents(), mgr.Errors())
		require.NoError(collect, err)
		require.NotNil(collect, componentStates)
		require.Len(collect, componentStates, 1)
		componentState := componentStates[0]
		assert.Equal(collect, componentState.State.State, client.UnitStateStopped)
	}, time.Second*5, time.Millisecond)
}

func getFromChannelOrErrorWithContext[T any](t *testing.T, ctx context.Context, ch <-chan T, errCh <-chan error) (T, error) {
	t.Helper()
	var result T
	var err error
	for err == nil {
		select {
		case result = <-ch:
			return result, nil
		case err = <-errCh:
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	return result, err
}

func assertOtelStatusesEqualIgnoringTimestamps(t require.TestingT, a, b *status.AggregateStatus) bool {
	if a == nil || b == nil {
		return assert.Equal(t, a, b)
	}

	if !assert.Equal(t, a.Status(), b.Status()) {
		return false
	}

	if !assert.Equal(t, len(a.ComponentStatusMap), len(b.ComponentStatusMap)) {
		return false
	}

	for k, v := range a.ComponentStatusMap {
		if !assertOtelStatusesEqualIgnoringTimestamps(t, v, b.ComponentStatusMap[k]) {
			return false
		}
	}

	return true
}

func TestCalculateConfmapHash(t *testing.T) {
	t.Run("nil config returns zero", func(t *testing.T) {
		hash, err := calculateConfmapHash(nil)
		require.NoError(t, err)
		assert.Equal(t, []byte(nil), hash)
	})

	t.Run("same value gives same result", func(t *testing.T) {
		conf := confmap.NewFromStringMap(map[string]any{
			"key1": "value1",
			"key2": 123,
		})
		hash1, err := calculateConfmapHash(conf)
		require.NoError(t, err)
		hash2, err := calculateConfmapHash(conf)
		require.NoError(t, err)
		assert.Equal(t, hash1, hash2)
	})

	t.Run("different values give different results", func(t *testing.T) {
		conf1 := confmap.NewFromStringMap(map[string]any{
			"key1": "value1",
		})
		hash1, err := calculateConfmapHash(conf1)
		require.NoError(t, err)

		conf2 := confmap.NewFromStringMap(map[string]any{
			"key1": "value2",
		})
		hash2, err := calculateConfmapHash(conf2)
		require.NoError(t, err)

		assert.NotEqual(t, hash1, hash2)
	})

	t.Run("list of maps is processed correctly", func(t *testing.T) {
		conf1 := confmap.NewFromStringMap(map[string]any{
			"items": []any{
				map[string]any{"name": "A", "value": 1},
				map[string]any{"name": "B", "value": 2},
			},
		})
		hash1, err := calculateConfmapHash(conf1)
		require.NoError(t, err)

		t.Run("same list of maps gives same hash", func(t *testing.T) {
			conf2 := confmap.NewFromStringMap(map[string]any{
				"items": []any{
					map[string]any{"name": "A", "value": 1},
					map[string]any{"name": "B", "value": 2},
				},
			})
			hash2, err := calculateConfmapHash(conf2)
			require.NoError(t, err)
			assert.Equal(t, hash1, hash2)
		})

		t.Run("different order in list gives different hash", func(t *testing.T) {
			conf3 := confmap.NewFromStringMap(map[string]any{
				"items": []any{
					map[string]any{"name": "B", "value": 2},
					map[string]any{"name": "A", "value": 1},
				},
			})
			hash3, err := calculateConfmapHash(conf3)
			require.NoError(t, err)
			assert.NotEqual(t, hash1, hash3)
		})
	})
}

func TestOTelManager_maybeUpdateMergedConfig(t *testing.T) {
	t.Run("initial config", func(t *testing.T) {
		m := &OTelManager{}
		conf := confmap.NewFromStringMap(testConfig)

		updated, err := m.maybeUpdateMergedConfig(conf)

		require.NoError(t, err)
		assert.True(t, updated)
		assert.Equal(t, conf, m.mergedCollectorCfg)
		assert.NotEqual(t, uint64(0), m.mergedCollectorCfgHash)
	})

	t.Run("same config", func(t *testing.T) {
		conf := confmap.NewFromStringMap(testConfig)
		hash, err := calculateConfmapHash(conf)
		require.NoError(t, err)

		m := &OTelManager{
			mergedCollectorCfg:     conf,
			mergedCollectorCfgHash: hash,
		}

		updated, err := m.maybeUpdateMergedConfig(conf)

		require.NoError(t, err)
		assert.False(t, updated)
		assert.Equal(t, conf, m.mergedCollectorCfg)
		assert.Equal(t, hash, m.mergedCollectorCfgHash)
	})

	t.Run("different config", func(t *testing.T) {
		conf1 := confmap.NewFromStringMap(map[string]any{"key": "value1"})
		hash1, err := calculateConfmapHash(conf1)
		require.NoError(t, err)

		m := &OTelManager{
			mergedCollectorCfg:     conf1,
			mergedCollectorCfgHash: hash1,
		}

		conf2 := confmap.NewFromStringMap(map[string]any{"key": "value2"})
		hash2, err := calculateConfmapHash(conf2)
		require.NoError(t, err)

		updated, err := m.maybeUpdateMergedConfig(conf2)

		require.NoError(t, err)
		assert.True(t, updated)
		assert.Equal(t, conf2, m.mergedCollectorCfg)
		assert.Equal(t, hash2, m.mergedCollectorCfgHash)
		assert.NotEqual(t, hash1, m.mergedCollectorCfgHash)
	})

	t.Run("hashing error with previous config", func(t *testing.T) {
		conf1 := confmap.NewFromStringMap(map[string]any{"key": "value1"})
		hash1, err := calculateConfmapHash(conf1)
		require.NoError(t, err)

		m := &OTelManager{
			mergedCollectorCfg:     conf1,
			mergedCollectorCfgHash: hash1,
		}

		badConf := confmap.NewFromStringMap(map[string]any{"bad": make(chan int)})
		updated, err := m.maybeUpdateMergedConfig(badConf)

		require.Error(t, err)
		assert.True(t, updated, "update should proceed on hashing error")
		assert.Equal(t, badConf, m.mergedCollectorCfg)
		assert.Equal(t, []byte(nil), m.mergedCollectorCfgHash)
	})

	t.Run("hashing error with no previous config", func(t *testing.T) {
		m := &OTelManager{}

		badConf := confmap.NewFromStringMap(map[string]any{"bad": make(chan int)})
		updated, err := m.maybeUpdateMergedConfig(badConf)

		require.Error(t, err)
		assert.True(t, updated, "update should proceed on hashing error, even with no previous config")
		assert.Equal(t, badConf, m.mergedCollectorCfg)
		assert.Equal(t, []byte(nil), m.mergedCollectorCfgHash)
	})
}

func TestAddCollectorMetricsPort(t *testing.T) {
	expectedReader := map[string]any{
		"pull": map[string]any{
			"exporter": map[string]any{
				"prometheus": map[string]any{
					"host":                "localhost",
					"port":                fmt.Sprintf("${env:%s}", componentmonitoring.OtelCollectorMetricsPortEnvVarName),
					"without_scope_info":  true,
					"without_units":       true,
					"without_type_suffix": true,
				},
			},
		},
	}
	otelConfigWithReaders := func(readers any) *confmap.Conf {
		baseConf := confmap.NewFromStringMap(testConfig)
		err := baseConf.Merge(confmap.NewFromStringMap(map[string]any{
			"service": map[string]any{
				"telemetry": map[string]any{
					"metrics": map[string]any{
						"readers": readers,
					},
				},
			},
		}))
		require.NoError(t, err)
		return baseConf
	}

	t.Run("readers does not exist", func(t *testing.T) {
		conf := otelConfigWithReaders(nil)
		err := addCollectorMetricsReader(conf)
		require.NoError(t, err)

		readers := conf.Get("service::telemetry::metrics::readers")
		require.NotNil(t, readers)
		readersList, ok := readers.([]any)
		require.True(t, ok)
		require.Len(t, readersList, 1)

		assert.Equal(t, expectedReader, readersList[0])
	})

	t.Run("readers is an empty list", func(t *testing.T) {
		conf := otelConfigWithReaders([]any{})
		err := addCollectorMetricsReader(conf)
		require.NoError(t, err)

		readers := conf.Get("service::telemetry::metrics::readers")
		require.NotNil(t, readers)
		readersList, ok := readers.([]any)
		require.True(t, ok)
		require.Len(t, readersList, 1)

		assert.Equal(t, expectedReader, readersList[0])
	})

	t.Run("readers has existing items", func(t *testing.T) {
		existingReader := map[string]any{"foo": "bar"}
		conf := otelConfigWithReaders([]any{existingReader})
		err := addCollectorMetricsReader(conf)
		require.NoError(t, err)

		readers := conf.Get("service::telemetry::metrics::readers")
		require.NotNil(t, readers)
		readersList, ok := readers.([]any)
		require.True(t, ok)
		require.Len(t, readersList, 2)

		assert.Equal(t, existingReader, readersList[0])
		assert.Equal(t, expectedReader, readersList[1])
	})

	t.Run("readers is not a list", func(t *testing.T) {
		conf := otelConfigWithReaders("not a list")
		err := addCollectorMetricsReader(conf)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "couldn't convert value of service::telemetry::metrics::readers to a list")
	})
}

<<<<<<< HEAD
=======
func TestMonitoringReceiverProcessors(t *testing.T) {
	exporterName := "elasticsearch/" + translate.OtelNamePrefix + "monitoring"
	procName := translate.GetProcessorID("internal-telemetry-monitoring").String()
	// Processors are injected on the logs pipeline (connector → ES), which is only
	// created when an OTel-based monitoring exporter is present.
	logsPipelineName := "logs/" + translate.OtelNamePrefix + "internal-telemetry-monitoring"

	newCfg := func() *confmap.Conf {
		return confmap.NewFromStringMap(map[string]any{
			"exporters": map[string]any{exporterName: nil},
		})
	}

	// monitoringOutputComp builds a component routed to the monitoring output,
	// optionally merging extra fields into the output unit config.
	monitoringOutputComp := func(outputExtra ...map[string]any) component.Component {
		outputCfg := map[string]any{
			"type":  "elasticsearch",
			"hosts": []any{"localhost:9200"},
		}
		for _, extra := range outputExtra {
			maps.Copy(outputCfg, extra)
		}
		return component.Component{
			ID:         "filestream-monitoring",
			OutputType: "elasticsearch",
			OutputName: componentmonitoring.MonitoringOutput,
			Units: []component.Unit{
				{
					ID:     "filestream-monitoring-output",
					Type:   client.UnitTypeOutput,
					Config: component.MustExpectedConfig(outputCfg),
				},
			},
		}
	}

	// monitoringProcessorNames extracts the processor names from the monitoring
	// beatprocessor config, returning nil if no beatprocessor was injected.
	monitoringProcessorNames := func(t *testing.T, cfg *confmap.Conf) []string {
		t.Helper()
		m := cfg.ToStringMap()
		procsAny, ok := m["processors"]
		if !ok {
			return nil
		}
		procs, ok := procsAny.(map[string]any)
		if !ok {
			return nil
		}
		beatProcAny, ok := procs[procName]
		if !ok {
			return nil
		}
		beatProc, ok := beatProcAny.(map[string]any)
		if !ok {
			return nil
		}
		listAny, ok := beatProc["processors"]
		if !ok {
			return nil
		}
		list, ok := listAny.([]map[string]any)
		if !ok {
			return nil
		}
		names := make([]string, 0, len(list))
		for _, p := range list {
			for k := range p {
				names = append(names, k)
			}
		}
		return names
	}

	// applyGlobalFlags applies default processor flags via features.Apply and
	// registers a cleanup to restore the original state when the sub-test ends.
	applyGlobalFlags := func(t *testing.T, f features.DefaultProcessors) {
		t.Helper()
		orig := features.GetDefaultProcessors()
		t.Cleanup(func() {
			_ = features.Apply(internalConfig.MustNewConfigFrom(map[string]any{
				"agent.features.default_processors.add_host_metadata":       orig.AddHostMetadata,
				"agent.features.default_processors.add_cloud_metadata":      orig.AddCloudMetadata,
				"agent.features.default_processors.add_docker_metadata":     orig.AddDockerMetadata,
				"agent.features.default_processors.add_kubernetes_metadata": orig.AddKubernetesMetadata,
			}))
		})
		require.NoError(t, features.Apply(internalConfig.MustNewConfigFrom(map[string]any{
			"agent.features.default_processors.add_host_metadata":       f.AddHostMetadata,
			"agent.features.default_processors.add_cloud_metadata":      f.AddCloudMetadata,
			"agent.features.default_processors.add_docker_metadata":     f.AddDockerMetadata,
			"agent.features.default_processors.add_kubernetes_metadata": f.AddKubernetesMetadata,
		})))
	}

	t.Run("default processors applied", func(t *testing.T) {
		cfg := newCfg()
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{}, logp.NewNopLogger())
		require.NoError(t, err)

		names := monitoringProcessorNames(t, cfg)
		assert.ElementsMatch(t,
			[]string{"add_host_metadata", "add_cloud_metadata", "add_docker_metadata", "add_kubernetes_metadata"},
			names,
			"all four default processors should be present",
		)
		result := mapstr.M(cfg.ToStringMap()).Flatten()
		assert.ElementsMatch(t, []string{procName}, result["service.pipelines."+logsPipelineName+".processors"])
	})

	t.Run("globally disabled processor omitted from monitoring pipeline", func(t *testing.T) {
		applyGlobalFlags(t, features.DefaultProcessors{
			AddHostMetadata: true, AddCloudMetadata: false,
			AddDockerMetadata: true, AddKubernetesMetadata: true,
		})
		cfg := newCfg()
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{}, logp.NewNopLogger())
		require.NoError(t, err)

		names := monitoringProcessorNames(t, cfg)
		require.NotNil(t, names)
		assert.NotContains(t, names, "add_cloud_metadata")
		assert.Contains(t, names, "add_host_metadata")
		assert.Contains(t, names, "add_docker_metadata")
		assert.Contains(t, names, "add_kubernetes_metadata")
	})

	t.Run("all processors disabled globally leaves no beatprocessor", func(t *testing.T) {
		applyGlobalFlags(t, features.DefaultProcessors{
			AddHostMetadata: false, AddCloudMetadata: false,
			AddDockerMetadata: false, AddKubernetesMetadata: false,
		})

		cfg := newCfg()
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{}, logp.NewNopLogger())
		require.NoError(t, err)

		assert.Nil(t, monitoringProcessorNames(t, cfg), "no beatprocessor should be injected when all processors disabled")
		result := mapstr.M(cfg.ToStringMap()).Flatten()
		assert.Nil(t, result["service.pipelines."+logsPipelineName+".processors"], "logs pipeline should have no processors")
	})

	t.Run("per-output monitoring config disables a processor", func(t *testing.T) {
		comp := monitoringOutputComp(map[string]any{
			"default_processors": map[string]any{"add_host_metadata": false},
		})
		cfg := newCfg()
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{comp}, logp.NewNopLogger())
		require.NoError(t, err)

		names := monitoringProcessorNames(t, cfg)
		require.NotNil(t, names)
		assert.NotContains(t, names, "add_host_metadata")
		assert.Contains(t, names, "add_cloud_metadata")
		assert.Contains(t, names, "add_docker_metadata")
		assert.Contains(t, names, "add_kubernetes_metadata")
	})

	t.Run("per-output monitoring enabled:false leaves no beatprocessor", func(t *testing.T) {
		comp := monitoringOutputComp(map[string]any{
			"default_processors": map[string]any{"enabled": false},
		})
		cfg := newCfg()
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{comp}, logp.NewNopLogger())
		require.NoError(t, err)

		assert.Nil(t, monitoringProcessorNames(t, cfg), "no beatprocessor should be injected when all processors disabled per-output")
		result := mapstr.M(cfg.ToStringMap()).Flatten()
		assert.Nil(t, result["service.pipelines."+logsPipelineName+".processors"], "logs pipeline should have no processors")
	})
}

func TestMonitoringEventTemplateHostname(t *testing.T) {
	tmpl := mapstr.M(monitoringEventTemplate(&config.MonitoringConfig{}, &info.AgentInfo{}, "Test-Host"))
	name, err := tmpl.GetValue("agent.name")
	require.NoError(t, err)
	assert.Equal(t, "Test-Host", name)
	hostname, err := tmpl.GetValue("host.hostname")
	require.NoError(t, err)
	assert.Equal(t, "Test-Host", hostname)

	tmpl = mapstr.M(monitoringEventTemplate(&config.MonitoringConfig{}, &info.AgentInfo{}, ""))
	_, err = tmpl.GetValue("agent.name")
	assert.Error(t, err, "agent.name isn't set without a hostname")
	_, err = tmpl.GetValue("host")
	assert.Error(t, err, "host isn't set without a hostname")
}

func TestMonitoringReceiverFileExporter(t *testing.T) {
	receiverName := "internal-telemetry-monitoring"
	// The file exporter is on the metrics pipeline, which always exists.
	metricsPipelineName := "metrics/" + translate.OtelNamePrefix + receiverName
	// The logs pipeline (connector → ES) only exists when ES monitoring is configured.
	logsPipelineName := "logs/" + translate.OtelNamePrefix + receiverName
	fileExporterName := "file/" + translate.OtelNamePrefix + receiverName
	connectorName := elasticMonitoringConnectorName + "/" + translate.OtelNamePrefix + receiverName

	t.Run("with OTel monitoring exporter", func(t *testing.T) {
		// When an OTel-based monitoring exporter is present:
		// - metrics pipeline: receiver → [file exporter, connector]
		// - logs pipeline:    connector → ES monitoring exporter
		exporterName := "elasticsearch/" + translate.OtelNamePrefix + "monitoring"
		baseConfig := map[string]any{
			"exporters": map[string]any{
				exporterName: nil,
			},
		}
		cfg := confmap.NewFromStringMap(baseConfig)
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{}, logp.NewNopLogger())
		require.NoError(t, err, "injectMonitoringReceiver should succeed")
		result := mapstr.M(cfg.ToStringMap()).Flatten()

		// Metrics pipeline exports to file and to the connector.
		metricsExporters := result["service.pipelines."+metricsPipelineName+".exporters"]
		require.NotNil(t, metricsExporters, "metrics pipeline exporters should not be nil")
		assert.ElementsMatch(t,
			[]string{fileExporterName, connectorName},
			metricsExporters,
			"metrics pipeline should export to the file exporter and the connector",
		)

		// Logs pipeline (connector output) exports to ES.
		logsExporters := result["service.pipelines."+logsPipelineName+".exporters"]
		require.NotNil(t, logsExporters, "logs pipeline exporters should not be nil")
		assert.ElementsMatch(t,
			[]string{exporterName},
			logsExporters,
			"logs pipeline should export to the elasticsearch monitoring exporter",
		)
	})

	t.Run("without OTel monitoring exporter", func(t *testing.T) {
		// When no OTel-based monitoring exporter exists (e.g. classic HTTP-based
		// monitoring is in use), the metrics pipeline is still injected so that
		// internal telemetry is captured in the diagnostics file. No connector or
		// logs pipeline is added since there is no ES output to send logs to.
		cfg := confmap.NewFromStringMap(map[string]any{})
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{}, logp.NewNopLogger())
		require.NoError(t, err, "injectMonitoringReceiver should succeed without monitoring exporter")
		result := mapstr.M(cfg.ToStringMap()).Flatten()

		metricsExporters := result["service.pipelines."+metricsPipelineName+".exporters"]
		require.NotNil(t, metricsExporters, "metrics pipeline should still be created with file-only exporters")
		assert.ElementsMatch(t,
			[]string{fileExporterName},
			metricsExporters,
			"metrics pipeline should export only to the diagnostics file exporter when no OTel monitoring exporter is present",
		)

		// No connector, no logs pipeline.
		assert.Nil(t, result["connectors."+connectorName],
			"connector should not be injected when no OTel monitoring exporter is present")
		assert.Nil(t, result["service.pipelines."+logsPipelineName],
			"logs pipeline should not be created when no OTel monitoring exporter is present")
	})

	t.Run("file exporter config", func(t *testing.T) {
		cfg := confmap.NewFromStringMap(map[string]any{})
		err := injectMonitoringReceiver(cfg, &config.MonitoringConfig{}, &info.AgentInfo{}, "", []component.Component{}, logp.NewNopLogger())
		require.NoError(t, err, "injectMonitoringReceiver should succeed")
		result := mapstr.M(cfg.ToStringMap()).Flatten()

		// The file exporter path must be in paths.BuildLogs() — the same directory
		// that MakeInternalFileOutput writes to and that the diagnostics collector walks.
		expectedPath := filepath.Join(paths.BuildLogs(), internalTelemetryDiagnosticsFileName)
		assert.Equal(t, expectedPath, result["exporters."+fileExporterName+".path"],
			"file exporter path should be in paths.BuildLogs()")

		// Records are written as OTLP JSON metrics — format: json uses the same metrics
		// marshaler as the otlp_encoding extension, without needing a separate extension component.
		assert.Equal(t, "json", result["exporters."+fileExporterName+".format"])

		// Rotation settings: 10 MB cap with one backup.
		assert.Equal(t, defaultDiagnosticsFileSizeMB, result["exporters."+fileExporterName+".rotation.max_megabytes"])
		assert.Equal(t, 1, result["exporters."+fileExporterName+".rotation.max_backups"])

		// No on-disk compression: the diagnostics collector packages files into a zip using
		// deflate, and repetitive JSON compresses to ~4% of its original size in that
		// context — far better than the ~94% stored ratio of a pre-compressed zstd file.
		assert.Nil(t, result["exporters."+fileExporterName+".compression"],
			"compression should not be set; plain NDJSON deflates better inside the diagnostics zip")
	})
}

>>>>>>> 95e6e46 (Update the OTel configuration when the hostname changes (#18344))
// fakeCloseListener is a wrapper around a net.Listener that ignores the Close() method. This is used in a very particular
// port conflict test to ensure ports are not unbound while the otel collector tries to use them.
type fakeCloseListener struct {
	inner net.Listener
}

func (t *fakeCloseListener) Accept() (net.Conn, error) {
	return t.inner.Accept()
}

func (t *fakeCloseListener) Close() error {
	return nil
}

func (t *fakeCloseListener) Addr() net.Addr {
	return t.inner.Addr()
}
