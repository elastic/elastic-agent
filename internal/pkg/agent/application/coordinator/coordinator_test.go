// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package coordinator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"

	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"gopkg.in/yaml.v3"

	"github.com/elastic/beats/v7/pkg/mapstr"

	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.elastic.co/apm/v2/apmtest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/featuregate"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/elastic/beats/v7/pkg/logp"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/reexec"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/transpiler"
	"github.com/elastic/elastic-agent/internal/pkg/capabilities"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/diagnostics"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	otelmanager "github.com/elastic/elastic-agent/internal/pkg/otel/manager"
	"github.com/elastic/elastic-agent/internal/pkg/release"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	agentclient "github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/control/v2/cproto"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
	"github.com/elastic/elastic-agent/pkg/utils/broadcaster"
)

const (
	exeExt = ".exe"
)

var (
	fakeInputSpec = component.InputSpec{
		Name:      "fake",
		Platforms: []string{fmt.Sprintf("%s/%s", goruntime.GOOS, goruntime.GOARCH)},
		Outputs:   []string{"fake-output"},
		Command: &component.CommandSpec{
			Timeouts: component.CommandTimeoutSpec{
				Checkin: 30 * time.Second,
				Restart: 10 * time.Millisecond, // quick restart during tests
				Stop:    30 * time.Second,
			},
		},
	}
	fakeIsolatedUnitsInputSpec = component.InputSpec{
		Name:      "fake-isolated-units",
		Platforms: []string{fmt.Sprintf("%s/%s", goruntime.GOOS, goruntime.GOARCH)},
		Outputs:   []string{"fake-output"},
		Command: &component.CommandSpec{
			Timeouts: component.CommandTimeoutSpec{
				Checkin: 30 * time.Second,
				Restart: 10 * time.Millisecond, // quick restart during tests
				Stop:    30 * time.Second,
			},
		},
		IsolateUnits: true,
	}
)

// waitForState listens on the given stateChan for a state where stateCallback
// returns true, up to the given timeout duration, and reports a test failure
// if it doesn't arrive.
func waitForState(
	t testing.TB,
	stateChan chan State,
	stateCallback func(State) bool,
	timeout time.Duration,
) {
	t.Helper()
	timeoutChan := time.After(timeout)
	for {
		select {
		case state := <-stateChan:
			if stateCallback(state) {
				return
			}
		case <-timeoutChan:
			require.Fail(t, "timed out waiting for expected state")
			return
		}
	}
}

func TestComponentUpdateDiff(t *testing.T) {

	observedCore, observedLogs := observer.New(zapcore.DebugLevel)
	err := logp.ConfigureWithOutputs(logp.Config{
		Level:      logp.DebugLevel,
		ToStderr:   false,
		ToSyslog:   false,
		ToFiles:    false,
		ToEventLog: false,
	}, observedCore)
	require.NoError(t, err)

	cases := []struct {
		name    string
		old     []component.Component
		new     []component.Component
		logtest func(t *testing.T, logs UpdateStats)
	}{
		{
			name: "test-basic-removed",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
				},
				{
					ID:         "component-two",
					OutputType: "kafka",
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {

				require.Equal(t, []string{"component-two"}, logs.Components.Removed)
				require.Equal(t, []string{"kafka"}, logs.Outputs.Removed)
			},
		},
		{
			name: "test-added-and-removed",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
				},
				{
					ID:         "component-two",
					OutputType: "kafka",
				},
			},
			new: []component.Component{
				{
					ID:         "component-three",
					OutputType: "elasticsearch",
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.Equal(t, 2, len(logs.Components.Removed))
				require.Equal(t, []string{"component-three"}, logs.Components.Added)
				require.Equal(t, []string{"kafka"}, logs.Outputs.Removed)
			},
		},
		{
			name: "test-updated-component",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{ID: "unit-one"},
						{ID: "unit-two"},
						{ID: "unit-x"},
					},
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{ID: "unit-one"},
						{ID: "unit-two"},
						{ID: "unit-three"},
					},
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.Len(t, logs.Components.Added, 0)
				require.Len(t, logs.Components.Removed, 0)
				require.Len(t, logs.Components.Updated, 1)
				require.Contains(t, logs.Components.Updated[0], "unit-three: added")
				require.Contains(t, logs.Components.Updated[0], "unit-x: removed")
			},
		},
		{
			name: "test-updated-component-input-id",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{ID: "input-one"},
					},
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{ID: "input-two"},
					},
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.Len(t, logs.Components.Added, 0)
				require.Len(t, logs.Components.Removed, 0)
				require.Len(t, logs.Components.Updated, 1)
				require.Contains(t, logs.Components.Updated[0], "input-two: added")
				require.Contains(t, logs.Components.Updated[0], "input-one: removed")
			},
		}, {
			name: "just-change-output",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "logstash",
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.Len(t, logs.Components.Added, 0)
				require.Len(t, logs.Components.Removed, 0)
				require.Len(t, logs.Components.Updated, 0)
				require.Equal(t, []string{"elasticsearch"}, logs.Outputs.Removed)
				require.Equal(t, []string{"logstash"}, logs.Outputs.Added)
			},
		},
		{
			name: "config-update",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{
							ID:     "unit-one",
							Config: &proto.UnitExpectedConfig{Source: mustNewStruct(t, map[string]interface{}{"example": "value"})},
						},
					},
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{
							ID:     "unit-one",
							Config: &proto.UnitExpectedConfig{Source: mustNewStruct(t, map[string]interface{}{"example": "two"})},
						},
					},
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.NotEmpty(t, logs.Components.Updated)
			},
		},
		{
			name: "config-no-changes",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{
							ID:     "unit-one",
							Config: &proto.UnitExpectedConfig{Source: mustNewStruct(t, map[string]interface{}{"example": "value"})},
						},
					},
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{
							ID:     "unit-one",
							Config: &proto.UnitExpectedConfig{Source: mustNewStruct(t, map[string]interface{}{"example": "value"})},
						},
					},
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.Len(t, logs.Components.Updated, 0)
			},
		},
		{
			name: "config-source-nil",
			old: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{
							ID:     "unit-one",
							Config: &proto.UnitExpectedConfig{Id: "test"},
						},
					},
				},
			},
			new: []component.Component{
				{
					ID:         "component-one",
					OutputType: "elasticsearch",
					Units: []component.Unit{
						{
							ID:     "unit-one",
							Config: &proto.UnitExpectedConfig{Id: "test"},
						},
					},
				},
			},
			logtest: func(t *testing.T, logs UpdateStats) {
				require.Len(t, logs.Components.Updated, 0)
			},
		},
	}

	for _, testcase := range cases {

		t.Run(testcase.name, func(t *testing.T) {
			testCoord := Coordinator{
				logger:         logp.L(),
				componentModel: testcase.new,
			}
			testCoord.checkAndLogUpdate(testcase.old)

			obsLogs := observedLogs.All()
			last := obsLogs[len(obsLogs)-1]

			// extract the structured data from the log message
			testcase.logtest(t, last.Context[0].Interface.(UpdateStats))
		})
	}
}

func mustNewStruct(t *testing.T, v map[string]interface{}) *structpb.Struct {
	str, err := structpb.NewStruct(v)
	require.NoError(t, err)
	return str
}

func TestCoordinator_VarsMgr_Observe(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx)
	stateChan := coord.StateSubscribe(ctx, 32)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	// wait for it to be in starting state
	waitForState(t, stateChan, func(state State) bool {
		return state.State == agentclient.Starting &&
			state.Message == "Waiting for initial configuration and composable variables"
	}, 3*time.Second)

	// set vars state should stay same (until config)
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// State changes happen asynchronously in the Coordinator goroutine, so
	// wait a little bit to make sure no changes are reported; if the Vars
	// call does trigger a change, it should happen relatively quickly.
	select {
	case <-stateChan:
		assert.Fail(t, "Vars call shouldn't cause a state change")
	case <-time.After(50 * time.Millisecond):
	}

	// set configuration that has variables present
	cfg, err := config.NewConfigFrom(map[string]interface{}{
		"inputs": []interface{}{
			map[string]interface{}{
				"type": "filestream",
				"paths": []interface{}{
					"${env.filestream_path|env.log_path|'/var/log/syslog'}",
				},
			},
			map[string]interface{}{
				"type":      "windows",
				"condition": "${host.platform} == 'windows'",
			},
		},
	})
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	// healthy signals that the configuration has been computed
	waitForState(t, stateChan, func(state State) bool {
		return state.State == agentclient.Healthy && state.Message == "Running"
	}, 3*time.Second)

	// get the set observed vars from the fake vars manager
	varsMgr.observedMx.Lock()
	observed := varsMgr.observed
	varsMgr.observedMx.Unlock()

	// stop the coordinator
	cancel()
	err = <-coordCh
	require.NoError(t, err)

	// verify that the observed vars are the expected vars
	assert.Equal(t, []string{"env.filestream_path", "env.log_path", "host.platform"}, observed)
}

func TestCoordinator_State_Starting(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx)
	stateChan := coord.StateSubscribe(ctx, 32)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	waitForState(t, stateChan, func(state State) bool {
		return state.State == agentclient.Starting &&
			state.Message == "Waiting for initial configuration and composable variables"
	}, 3*time.Second)

	// set vars state should stay same (until config)
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// State changes happen asynchronously in the Coordinator goroutine, so
	// wait a little bit to make sure no changes are reported; if the Vars
	// call does trigger a change, it should happen relatively quickly.
	select {
	case <-stateChan:
		assert.Fail(t, "Vars call shouldn't cause a state change")
	case <-time.After(50 * time.Millisecond):
	}

	// set configuration should change to healthy
	cfg, err := config.NewConfigFrom(nil)
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	waitForState(t, stateChan, func(state State) bool {
		return state.State == agentclient.Healthy && state.Message == "Running"
	}, 3*time.Second)

	cancel()
	err = <-coordCh
	require.NoError(t, err)
}

func TestCoordinator_State_ConfigError_NotManaged(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// no configuration needed
	cfg, err := config.NewConfigFrom(nil)
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	// set an error on cfg manager
	const errorStr = "force error"
	cfgMgr.ReportError(ctx, errors.New(errorStr))
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Failed && strings.Contains(state.Message, "force error")
	}, 3*time.Second, 10*time.Millisecond)

	// clear error
	cfgMgr.ReportError(ctx, nil)
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Healthy && state.Message == "Running"
	}, 3*time.Second, 10*time.Millisecond)

	cancel()
	err = <-coordCh
	require.NoError(t, err)
}

func TestUpgradeSameErrorAcked(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upgradeManager := &fakeUpgradeManager{
		upgradeable: true,
		upgradeErr:  upgrade.ErrUpgradeSameVersion,
	}

	acker := &fakeActionAcker{}
	coord, _, _ := createCoordinator(t, ctx,
		ManagedCoordinator(true),
		WithUpgradeManager(upgradeManager),
		WithActionAcker(acker))

	var coordWait sync.WaitGroup
	coordWait.Add(1)
	go func() {
		coordWait.Done()
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	coordWait.Wait()

	action := fleetapi.NewAction(fleetapi.ActionTypeUpgrade)
	actionUpgrade, ok := action.(*fleetapi.ActionUpgrade)
	require.True(t, ok)

	acker.On("Ack", mock.Anything, actionUpgrade).Return(nil)
	acker.On("Commit", mock.Anything).Return(nil)

	require.NoError(t, coord.Upgrade(t.Context(), "9.0", []string{"http://localhost"}, actionUpgrade, WithSkipVerifyOverride(true), WithSkipDefaultPgp(true)))

	acker.AssertCalled(t, "Ack", mock.Anything, actionUpgrade)
	acker.AssertCalled(t, "Commit", mock.Anything)
}

func TestReplayedRollbackActionAcked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		coordCh := make(chan error, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		upgradeManager := &fakeUpgradeManager{
			upgradeable: true,
		}

		acker := &fakeActionAcker{}
		coord, _, _ := createCoordinator(t, ctx,
			ManagedCoordinator(true),
			WithUpgradeManager(upgradeManager),
			WithActionAcker(acker),
			WithRuntimeManager(&fakeRuntimeManager{}))

		go func() {
			err := coord.Run(ctx)
			if errors.Is(err, context.Canceled) {
				// allowed error
				err = nil
			}
			coordCh <- err
		}()

		// Wait for the coordinator goroutine to be durably blocked in its run loop.
		synctest.Wait()

		action := fleetapi.NewAction(fleetapi.ActionTypeUpgrade)
		actionUpgrade, ok := action.(*fleetapi.ActionUpgrade)
		require.True(t, ok)
		actionUpgrade.Data.Rollback = true
		actionUpgrade.Data.Version = release.VersionWithSnapshot()

		acker.On("Ack", mock.Anything, actionUpgrade).Return(nil)
		acker.On("Commit", mock.Anything).Return(nil)

		// A rollback targeting the current version should be detected as replayed and acked without processing
		require.NoError(t, coord.Upgrade(t.Context(), release.VersionWithSnapshot(), nil, actionUpgrade, WithRollback(true)))

		acker.AssertCalled(t, "Ack", mock.Anything, actionUpgrade)
		acker.AssertCalled(t, "Commit", mock.Anything)
		assert.False(t, upgradeManager.upgradeCalled, "upgrade should not have been called for a replayed rollback action")

		// Replayed rollback should report UpgradeDetails with StateRollback so that
		// Fleet knows the agent completed the rollback (not empty/nil details).
		// State propagation from Upgrade() to the stateBroadcaster happens on the
		// coordinator goroutine; synctest.Wait blocks until that propagation is done.
		synctest.Wait()
		state := coord.State()
		require.NotNil(t, state.UpgradeDetails, "upgrade details should be present after replayed rollback is handled")
		assert.Equal(t, details.StateRollback, state.UpgradeDetails.State, "upgrade details state should be rollback")

		cancel()
		require.NoError(t, <-coordCh)
	})
}

func TestPreUpgradeCallback(t *testing.T) {
	// Verify that WithPreUpgradeCallback is forwarded to upgradeMgr.Upgrade as an
	// upgrade.WithPreSymlinkCallback option. The callback is invoked by the
	// upgrader (not by the coordinator directly); if it returns an error the
	// whole upgrade fails and the error is propagated back to the caller.
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	upgradeManager := &fakeUpgradeManager{
		upgradeable: true,
		// No upgradeErr — the error comes from the pre-symlink callback itself.
	}

	acker := acker.NewMockAcker(t)
	coord, _, _ := createCoordinator(t, ctx,
		ManagedCoordinator(true),
		WithUpgradeManager(upgradeManager),
		WithActionAcker(acker))

	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	action := fleetapi.NewAction(fleetapi.ActionTypeUpgrade)
	actionUpgrade, ok := action.(*fleetapi.ActionUpgrade)
	require.True(t, ok)

	preUpgradeCallbackErr := errors.New("pre upgrade callback error")

	upgradeErr := coord.Upgrade(t.Context(), "9.0", []string{"http://localhost"}, actionUpgrade,
		WithSkipVerifyOverride(true), WithSkipDefaultPgp(true),
		WithPreUpgradeCallback(func(ctx context.Context, log *logger.Logger, action *fleetapi.ActionUpgrade) error {
			return preUpgradeCallbackErr
		}))

	assert.ErrorIs(t, upgradeErr, preUpgradeCallbackErr)
	assert.Nil(t, coord.overrideState)
	assert.Eventually(t, func() bool {
		ud := coord.State().UpgradeDetails
		return ud != nil && ud.State == details.StateFailed
	}, 10*time.Second, 100*time.Millisecond, "upgrade details are not set to failed")
}

func TestCoordinator_State_ConfigError_Managed(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx, ManagedCoordinator(true))
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// no configuration needed
	cfg, err := config.NewConfigFrom(nil)
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	// set an error on cfg manager
	cfgMgr.ReportError(ctx, errors.New("force error"))
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Healthy && state.Message == "Running" && state.FleetState == agentclient.Failed && state.FleetMessage == "force error"
	}, 3*time.Second, 10*time.Millisecond)

	// clear error
	cfgMgr.ReportError(ctx, nil)
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Healthy && state.Message == "Running" && state.FleetState == agentclient.Healthy && state.FleetMessage == "Connected"
	}, 3*time.Second, 10*time.Millisecond)

	// report a warning
	cfgMgr.ReportError(ctx, NewWarningError("some msg from Fleet"))
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Healthy && state.Message == "Running" && state.FleetState == agentclient.Degraded && state.FleetMessage == "some msg from Fleet"
	}, 3*time.Second, 10*time.Millisecond)

	// recover from warning error
	cfgMgr.ReportError(ctx, nil)
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Healthy && state.Message == "Running" && state.FleetState == agentclient.Healthy && state.FleetMessage == "Connected"
	}, 3*time.Second, 10*time.Millisecond)

	cancel()
	err = <-coordCh
	require.NoError(t, err)
}

func TestCoordinator_StateSubscribe(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	resultChan := make(chan error)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		subChan := coord.StateSubscribe(ctx, 32)
		for {
			select {
			case <-ctx.Done():
				resultChan <- ctx.Err()
				return
			case state := <-subChan:
				t.Logf("%+v", state)
				compState := getComponentState(state.Components, "fake-default")
				if compState != nil {
					unit, ok := compState.State.Units[runtime.ComponentUnitKey{UnitType: client.UnitTypeInput, UnitID: "fake-default-fake"}]
					if ok {
						if unit.State == client.UnitStateHealthy && unit.Message == "Healthy From Fake Config" {
							resultChan <- nil
							return
						}
					}
				}
			}
		}
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// set the configuration to run a fake input
	cfg, err := config.NewConfigFrom(map[string]interface{}{
		"outputs": map[string]interface{}{
			"default": map[string]interface{}{
				"type": "fake-output",
			},
		},
		"inputs": []interface{}{
			map[string]interface{}{
				"type":       "fake",
				"use_output": "default",
				"state":      client.UnitStateHealthy,
				"message":    "Healthy From Fake Config",
			},
		},
	})
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	err = <-resultChan
	require.NoError(t, err)
	cancel()

	err = <-coordCh
	require.NoError(t, err)
}

func TestCoordinator_StateSubscribeIsolatedUnits(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx, WithComponentInputSpec(fakeIsolatedUnitsInputSpec))
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	resultChan := make(chan error)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()

		subChan := coord.StateSubscribe(ctx, 32)
		for {
			select {
			case <-ctx.Done():
				resultChan <- ctx.Err()
				return
			case state := <-subChan:
				if len(state.Components) == 2 {
					compState0 := getComponentState(state.Components, "fake-isolated-units-default-fake-isolated-units-0")
					compState1 := getComponentState(state.Components, "fake-isolated-units-default-fake-isolated-units-1")
					if compState0 != nil && compState1 != nil {
						unit0, ok0 := compState0.State.Units[runtime.ComponentUnitKey{UnitType: client.UnitTypeInput, UnitID: "fake-isolated-units-default-fake-isolated-units-0-unit"}]
						unit1, ok1 := compState1.State.Units[runtime.ComponentUnitKey{UnitType: client.UnitTypeInput, UnitID: "fake-isolated-units-default-fake-isolated-units-1-unit"}]
						if ok0 && ok1 {
							if (unit0.State == client.UnitStateHealthy && unit0.Message == "Healthy From Fake Isolated Units 0 Config") &&
								(unit1.State == client.UnitStateHealthy && unit1.Message == "Healthy From Fake Isolated Units 1 Config") {
								resultChan <- nil
								return
							} else if unit0.State == client.UnitStateFailed && unit1.State == client.UnitStateFailed {
								// if you get a really strange failed state, check to make sure the mock binaries in
								// elastic-agent/pkg/component/fake/ are updated
								t.Fail()
								t.Logf("got units with failed state: %#v / %#v", unit1, unit0)
							}
						}
					}
				}
			}
		}
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// set the configuration to run a fake input
	cfg, err := config.NewConfigFrom(map[string]interface{}{
		"outputs": map[string]interface{}{
			"default": map[string]interface{}{
				"type": "fake-output",
			},
		},
		"inputs": []interface{}{
			map[string]interface{}{
				"id":         "fake-isolated-units-0",
				"type":       "fake-isolated-units",
				"use_output": "default",
				"state":      client.UnitStateHealthy,
				"message":    "Healthy From Fake Isolated Units 0 Config",
			},
			map[string]interface{}{
				"id":         "fake-isolated-units-1",
				"type":       "fake-isolated-units",
				"use_output": "default",
				"state":      client.UnitStateHealthy,
				"message":    "Healthy From Fake Isolated Units 1 Config",
			},
		},
	})
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	err = <-resultChan
	require.NoError(t, err)
	cancel()

	err = <-coordCh
	require.NoError(t, err)
}

func TestCollectManagerErrorsTimeout(t *testing.T) {
	handlerChan, _, _, _, _, _ := setupManagerShutdownChannels(time.Millisecond)
	// Don't send anything to the shutdown channels, causing a timeout
	// in collectManagerErrors
	waitAndTestError(t, func(err error) bool {
		return err != nil &&
			strings.Contains(err.Error(), "timeout while waiting for managers")
	}, handlerChan)
}

func TestCollectManagerErrorsOneResponse(t *testing.T) {
	handlerChan, _, _, config, _, _ := setupManagerShutdownChannels(10 * time.Millisecond)

	// Send an error for the config manager -- we should also get a
	// timeout error since we don't send anything on the other two channels.
	cfgErrStr := "config watcher error"
	config <- errors.New(cfgErrStr)

	waitAndTestError(t, func(err error) bool {
		return err != nil &&
			strings.Contains(err.Error(), cfgErrStr) &&
			strings.Contains(err.Error(), "timeout while waiting for managers")
	}, handlerChan)
}

func TestCollectManagerErrorsAllResponses(t *testing.T) {
	handlerChan, runtime, varWatcher, config, otel, upgradeMarkerWatcher := setupManagerShutdownChannels(5 * time.Second)
	runtimeErrStr := "runtime error"
	varsErrStr := "vars error"
	otelErrStr := "otel error"
	upgradeMarkerWatcherErrStr := "upgrade marker watcher error"
	runtime <- errors.New(runtimeErrStr)
	varWatcher <- errors.New(varsErrStr)
	config <- nil
	otel <- errors.New(otelErrStr)
	upgradeMarkerWatcher <- errors.New(upgradeMarkerWatcherErrStr)

	waitAndTestError(t, func(err error) bool {
		return err != nil &&
			strings.Contains(err.Error(), runtimeErrStr) &&
			strings.Contains(err.Error(), varsErrStr) &&
			strings.Contains(err.Error(), otelErrStr) &&
			strings.Contains(err.Error(), upgradeMarkerWatcherErrStr)
	}, handlerChan)
}

func TestCollectManagerErrorsAllResponsesNoErrors(t *testing.T) {
	handlerChan, runtime, varWatcher, config, otel, upgradeMarkerWatcher := setupManagerShutdownChannels(5 * time.Second)
	runtime <- nil
	varWatcher <- nil
	config <- context.Canceled
	otel <- nil
	upgradeMarkerWatcher <- nil

	// All errors are nil or context.Canceled, so collectManagerErrors
	// should also return nil.

	waitAndTestError(t, func(err error) bool {
		return err == nil
	}, handlerChan)
}

func waitAndTestError(t *testing.T, check func(error) bool, handlerErr chan error) {
	waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second*4)
	defer waitCancel()
	for {
		select {
		case <-waitCtx.Done():
			t.Fatalf("timed out while waiting for response from collectManagerErrors")
		case gotErr := <-handlerErr:
			if handlerErr != nil {
				if check(gotErr) {
					t.Logf("got correct error")
					return
				} else {
					t.Fatalf("got incorrect error: %s", gotErr)
				}
			}
		}
	}
}

func setupManagerShutdownChannels(timeout time.Duration) (chan error, chan error, chan error, chan error, chan error, chan error) {
	runtime := make(chan error)
	varWatcher := make(chan error)
	config := make(chan error)
	otelWatcher := make(chan error)
	upgradeMarkerWatcher := make(chan error)

	handlerChan := make(chan error)
	go func() {
		handlerErr := collectManagerErrors(timeout, varWatcher, runtime, config, otelWatcher, upgradeMarkerWatcher)
		handlerChan <- handlerErr
	}()

	return handlerChan, runtime, varWatcher, config, otelWatcher, upgradeMarkerWatcher
}

func TestCoordinator_ReExec(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// no need for anything to really run
	cfg, err := config.NewConfigFrom(nil)
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	called := false
	coord.ReExec(func() error {
		called = true
		return nil
	})
	assert.True(t, called)
	assert.Eventually(t, func() bool {
		state := coord.State()
		return state.State == agentclient.Stopping && state.Message == "Re-executing"
	}, 3*time.Second, 10*time.Millisecond)
	cancel()

	err = <-coordCh
	require.NoError(t, err)
}

func TestCoordinator_Upgrade(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, cfgMgr, varsMgr := createCoordinator(t, ctx)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// no need for anything to really run
	cfg, err := config.NewConfigFrom(nil)
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	err = coord.Upgrade(ctx, "9.0.0", nil, nil, WithSkipVerifyOverride(true), WithSkipDefaultPgp(false))
	require.ErrorIs(t, err, ErrNotUpgradable)
	cancel()

	err = <-coordCh
	require.NoError(t, err)
}

func TestCoordinator_UpgradeDetails(t *testing.T) {
	coordCh := make(chan error)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	expectedErr := errors.New("some upgrade error")
	upgradeManager := &fakeUpgradeManager{
		upgradeable: true,
		upgradeErr:  expectedErr,
	}
	coord, cfgMgr, varsMgr := createCoordinator(t, ctx, WithUpgradeManager(upgradeManager))
	require.Nil(t, coord.state.UpgradeDetails)
	go func() {
		err := coord.Run(ctx)
		if errors.Is(err, context.Canceled) {
			// allowed error
			err = nil
		}
		coordCh <- err
	}()

	// no vars used by the config
	varsMgr.Vars(ctx, []*transpiler.Vars{{}})

	// no need for anything to really run
	cfg, err := config.NewConfigFrom(nil)
	require.NoError(t, err)
	cfgMgr.Config(ctx, cfg)

	err = coord.Upgrade(ctx, "9.0.0", nil, nil, WithSkipVerifyOverride(true), WithSkipDefaultPgp(false))
	require.ErrorIs(t, expectedErr, err)
	cancel()

	err = <-coordCh
	require.NoError(t, err)

	require.Equal(t, details.StateFailed, coord.state.UpgradeDetails.State)
	require.Equal(t, details.StateRequested, coord.state.UpgradeDetails.Metadata.FailedState)
	require.Equal(t, expectedErr.Error(), coord.state.UpgradeDetails.Metadata.ErrorMsg)
}

func Test_ApplyPersistedConfig(t *testing.T) {
	cfgFile := filepath.Join(".", "testdata", "overrides.yml")

	testCases := []struct {
		name               string
		featureEnable      bool
		expectedLogs       bool
		expectedOutputType string
	}{
		{name: "enabled", featureEnable: true, expectedLogs: false, expectedOutputType: "kafka"},
		{name: "disabled", featureEnable: false, expectedLogs: true, expectedOutputType: "elasticsearch"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadFile(filepath.Join(".", "testdata", "config.yaml"))
			require.NoError(t, err)

			testLogger, observedLogs := loggertest.New("")
			err = applyPersistedConfig(testLogger, cfg, cfgFile, func() bool { return tc.featureEnable })
			require.NoError(t, err)

			found := false
			// check that a log message was emitted about disabling kafka output
			logs := observedLogs.All()
			for _, logEntry := range logs {
				if strings.Contains(logEntry.Message, "is disabled") {
					found = true
					break
				}
			}

			require.NotEqualf(t, tc.featureEnable, found, "expected log message")

			c := &configuration.Configuration{}
			require.NoError(t, cfg.Agent.Unpack(&c))

			require.Equal(t, tc.expectedLogs, c.Settings.MonitoringConfig.MonitorLogs)
			require.True(t, c.Settings.MonitoringConfig.MonitorMetrics)
			require.True(t, c.Settings.MonitoringConfig.Enabled)

			// make sure output is not kafka
			oc, err := cfg.Agent.Child("outputs", -1)
			require.NoError(t, err)

			do, err := oc.Child("default", -1)
			require.NoError(t, err)
			outputType, err := do.String("type", -1)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedOutputType, outputType, "output type should be %s, got %s", tc.expectedOutputType, outputType)
		})
	}
}

func TestExtensionsAreMergedInOrder(t *testing.T) {
	testCases := []struct {
		name                    string
		fleetFile               string
		persistedFile           string
		expectedExtensionsOrder []string
	}{
		{
			name:          "extensions are merged in the order of the source file",
			fleetFile:     filepath.Join(".", "testdata", "config_fleet.yaml"),
			persistedFile: filepath.Join(".", "testdata", "service_populated.yaml"),
			expectedExtensionsOrder: []string{
				"headers_setter/fleet",
				"headers_setter/api_key",
				"headers_setter/persisted",
			},
		},
		{
			name:          "extensions are merged in the order of the source file",
			fleetFile:     filepath.Join(".", "testdata", "config_fleet.yaml"),
			persistedFile: filepath.Join(".", "testdata", "service_populated_with_dup.yaml"),
			expectedExtensionsOrder: []string{
				"headers_setter/fleet",
				"headers_setter/api_key",
				"headers_setter/persisted",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fleetCfg, err := config.LoadFile(tc.fleetFile)
			require.NoError(t, err)

			testLogger, _ := loggertest.New("")

			registry := featuregate.GlobalRegistry()
			require.NoError(t, registry.Set("confmap.enableMergeAppendOption", true))
			t.Cleanup(func() {
				_ = registry.Set("confmap.enableMergeAppendOption", false)
			})

			err = applyPersistedConfig(testLogger, fleetCfg, tc.persistedFile)
			require.NoError(t, err)

			// verify extensions contain both values
			extensions, ok := fleetCfg.OTel.Get("extensions").(map[string]interface{})
			require.True(t, ok)
			require.Equal(t, len(tc.expectedExtensionsOrder), len(extensions))
			for _, ext := range tc.expectedExtensionsOrder {
				_, ok = extensions[ext]
				require.True(t, ok)
			}

			// verify service contains both values in service.extensions array

			serviceExtensions, ok := fleetCfg.OTel.Get("service::extensions").([]any)
			require.True(t, ok)
			require.Equal(t, len(tc.expectedExtensionsOrder), len(serviceExtensions))
			for i := range len(tc.expectedExtensionsOrder) {
				require.Equal(t, tc.expectedExtensionsOrder[i], serviceExtensions[i].(string))
			}
		})
	}
}

func TestOtelConfigIsMerged(t *testing.T) {
	// this test loads config from service_populated.yaml and verifies that the extensions are merged
	// with already prepopulated extensions in agent configuration
	// we are testing extensions, processors, pipelines, exporters
	// those coming from file are named type/persisted those from config type/fleet
	// test passes when all extensions, processors, pipelines, exporters are present in the merged config
	// single test for all of those
	// we're testing these keys:
	// - extensions
	// - service.extensions
	// - service.pipelines
	// - processors
	// - pipelines
	// - exporters
	// - receivers

	fleetCfg, err := config.LoadFile(filepath.Join(".", "testdata", "config_fleet.yaml"))
	require.NoError(t, err)

	testLogger, _ := loggertest.New("")

	registry := featuregate.GlobalRegistry()
	require.NoError(t, registry.Set("confmap.enableMergeAppendOption", true))
	t.Cleanup(func() {
		_ = registry.Set("confmap.enableMergeAppendOption", false)
	})

	err = applyPersistedConfig(testLogger, fleetCfg, filepath.Join(".", "testdata", "service_populated.yaml"))
	require.NoError(t, err)

	// verify extensions contain both values
	extensions, ok := fleetCfg.OTel.Get("extensions").(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, 3, len(extensions))
	_, ok = extensions["headers_setter/persisted"]
	require.True(t, ok)
	_, ok = extensions["headers_setter/api_key"]
	require.True(t, ok)
	_, ok = extensions["headers_setter/fleet"]
	require.True(t, ok)

	// verify service contains both values in service.extensions array

	serviceExtensions, ok := fleetCfg.OTel.Get("service::extensions").([]any)
	require.True(t, ok)
	require.Equal(t, 3, len(serviceExtensions))
	require.Equal(t, "headers_setter/fleet", serviceExtensions[0].(string))
	require.Equal(t, "headers_setter/api_key", serviceExtensions[1].(string))
	require.Equal(t, "headers_setter/persisted", serviceExtensions[2].(string))

	// verify processors contain both values
	processors, ok := fleetCfg.OTel.Get("processors").(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, 2, len(processors))
	_, ok = processors["batch/persisted"]
	require.True(t, ok)
	_, ok = processors["batch/fleet"]
	require.True(t, ok)

	// verify service contains both values in service.pipelines map
	pipelines, ok := fleetCfg.OTel.Get("service::pipelines").(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, 2, len(pipelines))
	_, ok = pipelines["logs/persisted"]
	require.True(t, ok)
	_, ok = pipelines["logs/fleet"]
	require.True(t, ok)

	// verify exporters contain both values
	exporters, ok := fleetCfg.OTel.Get("exporters").(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, 2, len(exporters))
	_, ok = exporters["nop/persisted"]
	require.True(t, ok)
	_, ok = exporters["nop/fleet"]
	require.True(t, ok)

	// verify receivers contain both values
	receivers, ok := fleetCfg.OTel.Get("receivers").(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, 2, len(receivers))
	_, ok = receivers["nop/persisted"]
	require.True(t, ok)
	_, ok = receivers["nop/fleet"]
	require.True(t, ok)

}

// Test_Coordinator_OTelManagerReceivesPersistedConfig verifies that the OTel manager
// receives the correct configuration when both persisted config and Fleet config contain
// OTel configuration. This test specifically checks the timing fix where c.otelCfg must
// be set before refreshComponentModel is called.
func Test_Coordinator_OTelManagerReceivesPersistedConfig(t *testing.T) {
	tests := []struct {
		name                string
		fleetConfigYAML     string
		persistedConfigYAML string
		expectedOTelYAML    string // Expected OTel config passed to manager
	}{
		{
			name: "local otel collector and fleet with otel collector config merged",
			fleetConfigYAML: `
outputs:
  default:
    type: elasticsearch
    hosts: ["localhost:9200"]
service:
  telemetry:
    logs:
      level: info
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
`,
			persistedConfigYAML: `
service:
  telemetry:
    resource:
      policy_id: my-policy-123
    metrics:
      level: detailed
      readers:
        - periodic:
            exporter:
              otlp:
                endpoint: http://localhost:4318
`,
			expectedOTelYAML: `
service:
  telemetry:
    logs:
      level: info
    resource:
      policy_id: my-policy-123
    metrics:
      level: detailed
      readers:
        - periodic:
            exporter:
              otlp:
                endpoint: http://localhost:4318
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
`,
		},
		{
			name: "local otel collector but no otel collector config from fleet",
			fleetConfigYAML: `
outputs:
  default:
    type: elasticsearch
    hosts: ["localhost:9200"]
`,
			persistedConfigYAML: `
service:
  telemetry:
    resource:
      policy_id: my-policy-456
    logs:
      level: debug
      processors:
        - batch:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: http://otlp-endpoint:4318
receivers:
  hostmetrics:
    collection_interval: 30s
`,
			expectedOTelYAML: `
service:
  telemetry:
    resource:
      policy_id: my-policy-456
    logs:
      level: debug
      processors:
        - batch:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: http://otlp-endpoint:4318
receivers:
  hostmetrics:
    collection_interval: 30s
`,
		},
		{
			name: "no local collector config but otel collector config in fleet",
			fleetConfigYAML: `
outputs:
  default:
    type: elasticsearch
    hosts: ["localhost:9200"]
service:
  telemetry:
    metrics:
      level: normal
exporters:
  logging:
    loglevel: debug
`,
			persistedConfigYAML: `
agent:
  monitoring:
    enabled: true
`,
			expectedOTelYAML: `
service:
  telemetry:
    metrics:
      level: normal
exporters:
  logging:
    loglevel: debug
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create temporary directory for config
			tempDir := t.TempDir()

			// Override the config path to point to our temp directory
			pathstest.SetConfig(t, tempDir)

			// Write persisted config file where paths.ConfigFile() expects it
			persistedConfigPath := paths.ConfigFile()
			err := os.WriteFile(persistedConfigPath, []byte(tt.persistedConfigYAML), 0644)
			require.NoError(t, err)

			// Parse fleet config
			fleetCfg := config.MustNewConfigFrom(tt.fleetConfigYAML)

			// Create a fake capabilities that allows fleet override
			fakeCaps := &fakeCapabilities{}
			fakeCaps.On("AllowFleetOverride").Once().Return(true)

			// applyPersistedConfig will only be applied in containerized environment
			platform := component.PlatformDetail{Platform: component.Platform{OS: component.Container}}
			specs, err := component.NewRuntimeSpecs(platform, nil)
			require.NoError(t, err)

			// Track what config the OTel manager receives
			var receivedOTelCfg *confmap.Conf
			fakeOTel := &fakeOTelManager{
				updateCollectorCallback: func(update otelmanager.ConfigUpdate) error {
					receivedOTelCfg = update.CollectorConfig
					return nil
				},
			}

			// Set up minimal Coordinator for processConfig
			coord := &Coordinator{
				logger:     logp.NewLogger("testing"),
				agentInfo:  &info.AgentInfo{},
				vars:       emptyVars(t),
				ast:        emptyAST(t),
				caps:       fakeCaps,
				runtimeMgr: &fakeRuntimeManager{},
				otelMgr:    fakeOTel,
				specs:      specs,
			}

			// Call processConfig - this triggers the entire flow
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			err = coord.processConfig(ctx, fleetCfg)
			require.NoError(t, err)

			// Verify the OTel manager received the correct merged configuration
			require.NotNil(t, receivedOTelCfg, "OTel manager should have received a configuration")

			// Convert received config to YAML for comparison
			actualOtelMap := receivedOTelCfg.ToStringMap()
			actualYAML, err := yaml.Marshal(actualOtelMap)
			require.NoError(t, err, "failed to marshal received OTel config to YAML")

			// Compare the YAML content
			require.YAMLEq(t, tt.expectedOTelYAML, string(actualYAML),
				"OTel manager should receive the merged configuration including persisted config")
		})
	}
}

func TestProcessConfig_TagsAreApplied(t *testing.T) {
	tests := []struct {
		name       string
		standalone bool
	}{
		{name: "standalone mode", standalone: true},
		{name: "managed mode", standalone: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockAgent := info.NewMockAgent(t)
			mockAgent.EXPECT().IsStandalone().Return(tt.standalone).Once()
			mockAgent.EXPECT().SetTags([]string{"tag1", "tag2"}).Return().Once()
			mockAgent.EXPECT().GetTags().Return([]string{"tag1", "tag2"}).Once()

			coord := &Coordinator{
				logger:    logp.NewLogger("testing"),
				agentInfo: mockAgent,
			}

			cfg := config.MustNewConfigFrom(map[string]interface{}{
				// tag1 should be deduplicated since it appears twice and has leading/trailing spaces.
				"agent.tags": []string{"tag1", "tag2", " tag1 "},
			})
			err := coord.processConfig(t.Context(), cfg)
			require.NoError(t, err)

			assert.Equal(t, []string{"tag1", "tag2"}, coord.state.Tags)
			assert.Equal(t, []string{"tag1", "tag2"}, coord.agentInfo.GetTags())
		})
	}
}

func TestProcessConfig_SecretPathsDoNotMutateLiveConfig(t *testing.T) {
	coord := &Coordinator{
		logger:     logp.NewLogger("testing"),
		agentInfo:  &info.AgentInfo{},
		vars:       emptyVars(t),
		ast:        emptyAST(t),
		runtimeMgr: &fakeRuntimeManager{},
		otelMgr:    &fakeOTelManager{},
		specs:      component.RuntimeSpecs{},
	}

	cfg := config.MustNewConfigFrom(map[string]any{
		"secret_paths": []any{
			"inputs.0.streams.0.check.response.headers.X-Verify-Token",
			"inputs.0.streams.0.check.response.body.positive.0",
			"inputs.0.streams.0.params.subdomain.example.com",
		},
		"outputs": map[string]any{
			"default": map[string]any{
				"type":  "elasticsearch",
				"hosts": []any{"https://localhost:9200"},
			},
		},
		"inputs": []any{
			map[string]any{
				"id":         "synthetics-http-1",
				"type":       "synthetics/http",
				"use_output": "default",
				"streams": []any{
					map[string]any{
						"id": "synthetics/http-stream-1",
						"check": map[string]any{
							"response": map[string]any{
								"headers": map[string]any{
									"X-Verify-Token": "verify-secret",
								},
								"body": map[string]any{
									"positive": []any{"ACK_TOKEN_55"},
								},
							},
						},
						"params": map[string]any{
							"subdomain.example.com": "dotted-secret",
						},
					},
				},
			},
		},
	})

	require.NoError(t, coord.processConfig(t.Context(), cfg))
	require.NotNil(t, coord.derivedConfig)

	inputs, ok := coord.derivedConfig["inputs"].([]any)
	require.True(t, ok)
	require.Len(t, inputs, 1)
	stream := inputs[0].(map[string]any)["streams"].([]any)[0].(map[string]any)
	check := stream["check"].(map[string]any)["response"].(map[string]any)

	// Dynamic maps must not receive __mark_redact_* sibling keys.
	assert.Equal(t, map[string]any{
		"X-Verify-Token": "verify-secret",
	}, check["headers"])

	// Primitive arrays must remain slices (not be converted into maps).
	assert.Equal(t, []any{"ACK_TOKEN_55"}, check["body"].(map[string]any)["positive"])

	// Params must contain no __mark_redact_* marker keys.
	assert.NotContains(t, fmt.Sprint(stream["params"]), diagnostics.RedactionMarkerPrefix)
}

// fakeCapabilities implements the capabilities.Capabilities interface for testing
type fakeCapabilities struct {
	mock.Mock
}

func (f *fakeCapabilities) AllowUpgrade(version string, sources []string) bool {
	args := f.Called(version, sources)
	return args.Bool(0)
}

func (f *fakeCapabilities) FilterUpgradeSources(version string, sources []string) []string {
	args := f.Called(version, sources)
	return args.Get(0).([]string)
}

func (f *fakeCapabilities) AllowInput(name string) bool {
	args := f.Called(name)
	return args.Bool(0)
}

func (f *fakeCapabilities) AllowOutput(name string) bool {
	args := f.Called(name)
	return args.Bool(0)
}

func (f *fakeCapabilities) AllowFleetOverride() bool {
	args := f.Called()
	return args.Bool(0)
}

func BenchmarkCoordinator_generateComponentModel(b *testing.B) {
	// load variables
	varsMaps := []map[string]any{}
	varsMapsBytes, err := os.ReadFile("./testdata/variables.yaml")
	require.NoError(b, err)
	err = yaml.Unmarshal(varsMapsBytes, &varsMaps)
	require.NoError(b, err)
	vars := make([]*transpiler.Vars, len(varsMaps))
	for i, vm := range varsMaps {
		vars[i], err = transpiler.NewVars(fmt.Sprintf("%d", i), vm, mapstr.M{}, "")
		require.NoError(b, err)
	}

	// load config
	cfgMap := map[string]any{}
	cfgMapBytes, err := os.ReadFile("./testdata/config.yaml")
	require.NoError(b, err)
	err = yaml.Unmarshal(cfgMapBytes, &cfgMap)
	require.NoError(b, err)
	cfg, err := config.NewConfigFrom(cfgMap)
	require.NoError(b, err)
	cfgMap, err = cfg.ToMapStr()
	require.NoError(b, err)
	cfgAst, err := transpiler.NewAST(cfgMap)
	require.NoError(b, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coord, _, _ := createCoordinator(b, ctx)

	coord.ast = cfgAst
	coord.vars = vars

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err = coord.generateComponentModel()
		require.NoError(b, err)
	}

}

type createCoordinatorOpts struct {
	managed        bool
	upgradeManager UpgradeManager
	compInputSpec  component.InputSpec
	acker          acker.Acker
	runtimeManager RuntimeManager
}

type CoordinatorOpt func(o *createCoordinatorOpts)

func ManagedCoordinator(managed bool) CoordinatorOpt {
	return func(o *createCoordinatorOpts) {
		o.managed = managed
	}
}

func WithUpgradeManager(upgradeManager UpgradeManager) CoordinatorOpt {
	return func(o *createCoordinatorOpts) {
		o.upgradeManager = upgradeManager
	}
}

func WithActionAcker(acker acker.Acker) CoordinatorOpt {
	return func(o *createCoordinatorOpts) {
		o.acker = acker
	}
}

func WithComponentInputSpec(spec component.InputSpec) CoordinatorOpt {
	return func(o *createCoordinatorOpts) {
		o.compInputSpec = spec
	}
}

func WithRuntimeManager(rm RuntimeManager) CoordinatorOpt {
	return func(o *createCoordinatorOpts) {
		o.runtimeManager = rm
	}
}

// createCoordinator creates a coordinator that using a fake config manager and a fake vars manager.
//
// The runtime specifications is set up to use the fake component.
func createCoordinator(t testing.TB, ctx context.Context, opts ...CoordinatorOpt) (*Coordinator, *fakeConfigManager, *fakeVarsManager) {
	t.Helper()

	o := &createCoordinatorOpts{
		compInputSpec: fakeInputSpec,
	}
	for _, opt := range opts {
		opt(o)
	}

	l := newErrorLogger(t)

	ai, err := info.NewAgentInfo(ctx, false)
	require.NoError(t, err)

	componentSpec := component.InputRuntimeSpec{
		InputType:  "fake",
		BinaryName: "",
		BinaryPath: testBinary(t, "component"),
		Spec:       o.compInputSpec,
	}

	platform, err := component.LoadPlatformDetail()
	require.NoError(t, err)
	specs, err := component.NewRuntimeSpecs(platform, []component.InputRuntimeSpec{componentSpec})
	require.NoError(t, err)

	monitoringMgr := newTestMonitoringMgr()
	cfg := configuration.DefaultConfiguration()
	var rm RuntimeManager
	if o.runtimeManager != nil {
		rm = o.runtimeManager
	} else {
		grpcCfg := cfg.Settings.GRPC
		grpcCfg.Port = 0
		realRM, err := runtime.NewManager(l, l, ai, apmtest.DiscardTracer, monitoringMgr, grpcCfg)
		require.NoError(t, err)
		rm = realRM
	}
	otelMgr := &fakeOTelManager{}
	caps, err := capabilities.LoadFile(paths.AgentCapabilitiesPath(), l)
	require.NoError(t, err)

	cfgMgr := newFakeConfigManager()
	varsMgr := newFakeVarsManager()

	upgradeManager := o.upgradeManager
	if upgradeManager == nil {
		upgradeManager = &fakeUpgradeManager{}
	}

	acker := o.acker
	if acker == nil {
		acker = &fakeActionAcker{}
	}
	coord := New(l, cfg, logp.DebugLevel, ai, specs, &fakeReExecManager{}, upgradeManager, rm, cfgMgr, varsMgr, caps, monitoringMgr, o.managed, otelMgr, acker, nil, nil)
	return coord, cfgMgr, varsMgr
}

func getComponentState(states []runtime.ComponentComponentState, componentID string) *runtime.ComponentComponentState {
	for _, state := range states {
		if state.Component.ID == componentID {
			return &state
		}
	}
	return nil
}

func newErrorLogger(t testing.TB) *logger.Logger {
	t.Helper()

	loggerCfg := logger.DefaultLoggingConfig()
	loggerCfg.Level = logp.ErrorLevel

	eventLoggerCfg := logger.DefaultEventLoggingConfig()
	eventLoggerCfg.Level = loggerCfg.Level

	log, err := logger.NewFromConfig("", loggerCfg, eventLoggerCfg, false)
	require.NoError(t, err)
	return log
}

type fakeReExecManager struct {
}

func (f *fakeReExecManager) ReExec(callback reexec.ShutdownCallbackFn, _ ...string) {
	if callback != nil {
		_ = callback()
	}
}

var _ acker.Acker = &fakeActionAcker{}

type fakeActionAcker struct {
	mock.Mock
}

func (f *fakeActionAcker) Ack(ctx context.Context, action fleetapi.Action) error {
	args := f.Called(ctx, action)
	return args.Error(0)
}

func (f *fakeActionAcker) Commit(ctx context.Context) error {
	args := f.Called(ctx)
	return args.Error(0)
}

type fakeUpgradeManager struct {
	upgradeable   bool
	upgradeErr    error // An error to return when Upgrade is called
	upgradeCalled bool  // Set when Upgrade is called
}

func (f *fakeUpgradeManager) Upgradeable() bool {
	return f.upgradeable
}

func (f *fakeUpgradeManager) Reload(cfg *config.Config) error {
	return nil
}

func (f *fakeUpgradeManager) Upgrade(ctx context.Context, version string, rollback bool, sources []string, action *fleetapi.ActionUpgrade, details *details.Details, skipVerifyOverride bool, skipDefaultPgp bool, pgpBytes []string, opts ...upgrade.Option) (_ reexec.ShutdownCallbackFn, err error) {
	f.upgradeCalled = true
	if cbErr := upgrade.InvokePreSymlinkCallback(opts, ctx, nil, action); cbErr != nil {
		return nil, cbErr
	}
	if f.upgradeErr != nil {
		return nil, f.upgradeErr
	}
	return func() error { return nil }, nil
}

func (f *fakeUpgradeManager) Ack(ctx context.Context, acker acker.Acker) error {
	if acker != nil {
		return acker.Ack(ctx, fleetapi.NewAction(fleetapi.ActionTypeUnknown))
	}
	return nil
}

func (f *fakeUpgradeManager) AckAction(ctx context.Context, acker acker.Acker, action fleetapi.Action) error {
	if acker == nil {
		return nil
	}
	if err := acker.Ack(ctx, action); err != nil {
		return err
	}
	if err := acker.Commit(ctx); err != nil {
		return err
	}
	return nil
}

func (f *fakeUpgradeManager) MarkerWatcher() upgrade.MarkerWatcher {
	return nil
}

type testMonitoringManager struct{}

func newTestMonitoringMgr() *testMonitoringManager { return &testMonitoringManager{} }

func (*testMonitoringManager) EnrichArgs(_, _ string, args []string) []string { return args }
func (*testMonitoringManager) Prepare(string) error                           { return nil }
func (*testMonitoringManager) Cleanup(string) error                           { return nil }
func (*testMonitoringManager) Enabled() bool                                  { return false }
func (*testMonitoringManager) Reload(rawConfig *config.Config) error          { return nil }
func (*testMonitoringManager) MonitoringConfig(map[string]interface{}, []component.Component, map[string]uint64) (map[string]interface{}, error) {
	return nil, nil
}
func (*testMonitoringManager) ComponentMonitoringConfig(_, _ string) map[string]interface{} {
	return nil
}

type fakeConfigManager struct {
	errCh       chan error
	actionErrCh chan error
	cfgCh       chan ConfigChange
}

func newFakeConfigManager() *fakeConfigManager {
	return &fakeConfigManager{
		errCh:       make(chan error),
		actionErrCh: make(chan error),
		cfgCh:       make(chan ConfigChange),
	}
}

func (f *fakeConfigManager) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeConfigManager) Errors() <-chan error {
	return f.errCh
}

func (f *fakeConfigManager) ReportError(ctx context.Context, err error) {
	select {
	case <-ctx.Done():
	case f.errCh <- err:
	}
}

func (f *fakeConfigManager) ActionErrors() <-chan error {
	return f.actionErrCh
}

func (f *fakeConfigManager) ReportActionError(ctx context.Context, err error) {
	select {
	case <-ctx.Done():
	case f.actionErrCh <- err:
	}
}

func (f *fakeConfigManager) Watch() <-chan ConfigChange {
	return f.cfgCh
}

func (f *fakeConfigManager) Config(ctx context.Context, cfg *config.Config) {
	select {
	case <-ctx.Done():
	case f.cfgCh <- &configChange{cfg: cfg}:
	}
}

type configChange struct {
	cfg    *config.Config
	acked  bool  // Set if Ack() was called
	failed bool  // Set if Fail() was called
	err    error // Set to Fail's argument
}

func (l *configChange) Config() *config.Config {
	return l.cfg
}

func (l *configChange) Ack() error {
	l.acked = true
	return nil
}

func (l *configChange) Fail(err error) {
	l.failed = true
	l.err = err
}

type fakeVarsManager struct {
	varsMx sync.RWMutex
	vars   []*transpiler.Vars

	varsCh chan []*transpiler.Vars
	errCh  chan error

	observedMx sync.RWMutex
	observed   []string
}

func newFakeVarsManager() *fakeVarsManager {
	return &fakeVarsManager{
		varsCh: make(chan []*transpiler.Vars),
		errCh:  make(chan error),
	}
}

func (f *fakeVarsManager) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeVarsManager) Errors() <-chan error {
	return f.errCh
}

func (f *fakeVarsManager) ReportError(ctx context.Context, err error) {
	select {
	case <-ctx.Done():
	case f.errCh <- err:
	}
}

func (f *fakeVarsManager) Watch() <-chan []*transpiler.Vars {
	return f.varsCh
}

func (f *fakeVarsManager) Observe(ctx context.Context, observed []string) ([]*transpiler.Vars, error) {
	f.observedMx.Lock()
	defer f.observedMx.Unlock()
	f.observed = observed
	f.varsMx.RLock()
	defer f.varsMx.RUnlock()
	return f.vars, nil
}

func (f *fakeVarsManager) Vars(ctx context.Context, vars []*transpiler.Vars) {
	f.varsMx.Lock()
	f.vars = vars
	f.varsMx.Unlock()
	select {
	case <-ctx.Done():
	case f.varsCh <- vars:
	}
}

func (f *fakeVarsManager) DefaultProvider() string {
	return ""
}

// TestCoordinator_PerformAction_RoutesByRuntimeManager verifies that
// Coordinator.PerformAction routes to the otel manager for components running
// under the OTel runtime, and to the runtime (process) manager otherwise.
func TestCoordinator_PerformAction_RoutesByRuntimeManager(t *testing.T) {
	var runtimeCalled, otelCalled bool
	runtimeMgr := &fakeRuntimeManager{
		performActionCallback: func(_ context.Context, _ component.Component, _ component.Unit, _ string, _ map[string]interface{}) (map[string]interface{}, error) {
			runtimeCalled = true
			return map[string]interface{}{"via": "runtime"}, nil
		},
	}
	otelMgr := &fakeOTelManager{
		performActionCallback: func(_ context.Context, _ component.Component, _ component.Unit, _ string, _ map[string]interface{}) (map[string]interface{}, error) {
			otelCalled = true
			return map[string]interface{}{"via": "otel"}, nil
		},
	}
	coord := &Coordinator{
		runtimeMgr: runtimeMgr,
		otelMgr:    otelMgr,
	}

	t.Run("process runtime routes to runtimeMgr", func(t *testing.T) {
		runtimeCalled, otelCalled = false, false
		comp := component.Component{ID: "osquery-default", RuntimeManager: component.ProcessRuntimeManager}
		res, err := coord.PerformAction(context.Background(), comp, component.Unit{}, "osquery", nil)
		require.NoError(t, err)
		assert.Equal(t, map[string]interface{}{"via": "runtime"}, res)
		assert.True(t, runtimeCalled, "runtimeMgr.PerformAction should have been called")
		assert.False(t, otelCalled, "otelMgr.PerformAction should not have been called")
	})

	t.Run("otel runtime routes to otelMgr", func(t *testing.T) {
		runtimeCalled, otelCalled = false, false
		comp := component.Component{ID: "osquery-default", RuntimeManager: component.OtelRuntimeManager}
		res, err := coord.PerformAction(context.Background(), comp, component.Unit{}, "osquery", nil)
		require.NoError(t, err)
		assert.Equal(t, map[string]interface{}{"via": "otel"}, res)
		assert.True(t, otelCalled, "otelMgr.PerformAction should have been called")
		assert.False(t, runtimeCalled, "runtimeMgr.PerformAction should not have been called")
	})
}

var _ OTelManager = (*fakeOTelManager)(nil)

type fakeOTelManager struct {
	updateCollectorCallback             func(otelmanager.ConfigUpdate) error
	updateComponentCallback             func([]component.Component) error
	performDiagnosticsCallback          func(context.Context, ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic
	performComponentDiagnosticsCallback func(context.Context, []cproto.AdditionalDiagnosticRequest, ...component.Component) ([]runtime.ComponentDiagnostic, error)
	performActionCallback               func(context.Context, component.Component, component.Unit, string, map[string]interface{}) (map[string]interface{}, error)
	errChan                             chan error
	collectorStatusChan                 chan *status.AggregateStatus
	componentStateChan                  chan []runtime.ComponentComponentState
}

func (f *fakeOTelManager) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeOTelManager) Errors() <-chan error {
	return f.errChan
}

func (f *fakeOTelManager) Update(update otelmanager.ConfigUpdate) {
	var collectorResult, componentResult error
	if f.updateCollectorCallback != nil {
		collectorResult = f.updateCollectorCallback(update)
	}
	if f.errChan != nil && collectorResult != nil {
		// If a reporting channel is set, send the collectorResult to it
		f.errChan <- collectorResult
	}
	if f.updateComponentCallback != nil {
		componentResult = f.updateComponentCallback(update.Components)
	}
	if f.errChan != nil && componentResult != nil {
		// If a reporting channel is set, send the componentResult to it
		f.errChan <- componentResult
	}
}

func (f *fakeOTelManager) WatchCollector() <-chan *status.AggregateStatus {
	return f.collectorStatusChan
}

func (f *fakeOTelManager) WatchComponents() <-chan []runtime.ComponentComponentState {
	return f.componentStateChan
}

func (f *fakeOTelManager) MergedOtelConfig() *confmap.Conf { return nil }

func (f *fakeOTelManager) PerformDiagnostics(ctx context.Context, reqs ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic {
	if f.performDiagnosticsCallback != nil {
		return f.performDiagnosticsCallback(ctx, reqs...)
	}
	return nil
}

func (f *fakeOTelManager) PerformComponentDiagnostics(ctx context.Context, additionalMetrics []cproto.AdditionalDiagnosticRequest, req ...component.Component) ([]runtime.ComponentDiagnostic, error) {
	if f.performComponentDiagnosticsCallback != nil {
		return f.performComponentDiagnosticsCallback(ctx, additionalMetrics, req...)
	}
	return nil, nil
}

func (f *fakeOTelManager) PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error) {
	if f.performActionCallback != nil {
		return f.performActionCallback(ctx, comp, unit, name, params)
	}
	return nil, nil
}

// An implementation of the RuntimeManager interface for use in testing.
type fakeRuntimeManager struct {
	state                               []runtime.ComponentComponentState
	updateCallback                      func([]component.Component) error
	performDiagnosticsCallback          func(context.Context, ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic
	performComponentDiagnosticsCallback func(context.Context, []cproto.AdditionalDiagnosticRequest, ...component.Component) ([]runtime.ComponentDiagnostic, error)
	performActionCallback               func(context.Context, component.Component, component.Unit, string, map[string]interface{}) (map[string]interface{}, error)
	result                              error
	errChan                             chan error
}

func (r *fakeRuntimeManager) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (r *fakeRuntimeManager) Errors() <-chan error { return nil }

func (r *fakeRuntimeManager) Update(model component.Model) {
	r.result = nil
	if r.updateCallback != nil {
		r.result = r.updateCallback(model.Components)
	}
	if r.errChan != nil {
		// If a reporting channel is set, send the result to it
		r.errChan <- r.result
	}
}

// State returns the current components model state.
func (r *fakeRuntimeManager) State() []runtime.ComponentComponentState {
	return r.state
}

// PerformAction executes an action on a unit.
func (r *fakeRuntimeManager) PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error) {
	if r.performActionCallback != nil {
		return r.performActionCallback(ctx, comp, unit, name, params)
	}
	return nil, nil
}

// SubscribeAll provides an interface to watch for changes in all components.
func (r *fakeRuntimeManager) SubscribeAll(ctx context.Context) *runtime.SubscriptionAll {
	return runtime.NewSubscriptionAll(ctx)
}

// PerformDiagnostics executes the diagnostic action for the provided units. If no units are provided then
// it performs diagnostics for all current units.
func (r *fakeRuntimeManager) PerformDiagnostics(ctx context.Context, req ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic {
	if r.performDiagnosticsCallback != nil {
		return r.performDiagnosticsCallback(ctx, req...)
	}
	return nil
}

// PerformComponentDiagnostics  executes the diagnostic action for the provided components.
func (r *fakeRuntimeManager) PerformComponentDiagnostics(ctx context.Context, additionalMetrics []cproto.AdditionalDiagnosticRequest, req ...component.Component) ([]runtime.ComponentDiagnostic, error) {
	if r.performComponentDiagnosticsCallback != nil {
		return r.performComponentDiagnosticsCallback(ctx, additionalMetrics, req...)
	}
	return nil, nil
}

func testBinary(t testing.TB, name string) string {
	t.Helper()

	var err error
	binaryPath := filepath.Join("..", "..", "..", "..", "..", "pkg", "component", "fake", name, name)
	binaryPath, err = filepath.Abs(binaryPath)
	if err != nil {
		t.Fatalf("failed abs %s: %s", binaryPath, err)
	}
	if goruntime.GOOS == component.Windows {
		binaryPath += exeExt
	} else {
		err = os.Chown(binaryPath, os.Geteuid(), os.Getgid())
		if err != nil {
			t.Fatalf("failed chown %s: %s", binaryPath, err)
		}
		err = os.Chmod(binaryPath, 0755)
		if err != nil {
			t.Fatalf("failed chmod %s: %s", binaryPath, err)
		}
	}
	return binaryPath
}

func TestManagerShutdownTimeoutForComponents(t *testing.T) {
	makeCommandComponent := func(stopTimeout time.Duration) component.Component {
		return component.Component{
			InputSpec: &component.InputRuntimeSpec{
				Spec: component.InputSpec{
					Command: &component.CommandSpec{
						Timeouts: component.CommandTimeoutSpec{
							Stop: stopTimeout,
						},
					},
				},
			},
		}
	}

	makeServiceComponent := func() component.Component {
		return component.Component{
			InputSpec: &component.InputRuntimeSpec{
				Spec: component.InputSpec{
					Service: &component.ServiceSpec{},
				},
			},
		}
	}

	t.Run("no components returns minimum timeout", func(t *testing.T) {
		got := managerShutdownTimeoutForComponents(nil, nil)
		assert.Equal(t, minManagerShutdownTimeout, got)
	})

	t.Run("empty components returns minimum timeout", func(t *testing.T) {
		got := managerShutdownTimeoutForComponents(nil, []component.Component{})
		assert.Equal(t, minManagerShutdownTimeout, got)
	})

	t.Run("service-only components return minimum timeout", func(t *testing.T) {
		got := managerShutdownTimeoutForComponents(nil, []component.Component{makeServiceComponent()})
		assert.Equal(t, minManagerShutdownTimeout, got)
	})

	t.Run("command component with zero stop timeout returns minimum", func(t *testing.T) {
		got := managerShutdownTimeoutForComponents(nil, []component.Component{makeCommandComponent(0)})
		assert.Equal(t, minManagerShutdownTimeout, got)
	})

	t.Run("command component with small stop timeout adds buffer", func(t *testing.T) {
		got := managerShutdownTimeoutForComponents(nil, []component.Component{makeCommandComponent(10 * time.Second)})
		assert.Equal(t, 10*time.Second+runtime.ShutdownBuffer, got)
	})

	t.Run("command component with default 30s stop timeout is capped", func(t *testing.T) {
		got := managerShutdownTimeoutForComponents(nil, []component.Component{makeCommandComponent(30 * time.Second)})
		assert.Equal(t, runtime.ProcessStopTimeout, got, "30s + 5s buffer = 35s, capped at 30s")
	})

	t.Run("mix of command and service components uses command max", func(t *testing.T) {
		comps := []component.Component{
			makeServiceComponent(),
			makeCommandComponent(20 * time.Second),
			makeServiceComponent(),
		}
		got := managerShutdownTimeoutForComponents(nil, comps)
		assert.Equal(t, 20*time.Second+runtime.ShutdownBuffer, got)
	})

	t.Run("component without InputSpec is skipped", func(t *testing.T) {
		comps := []component.Component{
			{InputSpec: nil},
			makeCommandComponent(15 * time.Second),
		}
		got := managerShutdownTimeoutForComponents(nil, comps)
		assert.Equal(t, 15*time.Second+runtime.ShutdownBuffer, got)
	})
}

func TestUpdateManagersWithConfig_DefersOTelDuringRuntimeTransition(t *testing.T) {
	// Track which managers received updates and in what order.
	var mu sync.Mutex
	var updateOrder []string
	var runtimeComponents []component.Component
	var otelComponents []component.Component

	fakeRuntime := &fakeRuntimeManager{
		updateCallback: func(comps []component.Component) error {
			mu.Lock()
			updateOrder = append(updateOrder, "runtime")
			runtimeComponents = comps
			mu.Unlock()
			return nil
		},
	}
	fakeOTel := &fakeOTelManager{
		updateComponentCallback: func(comps []component.Component) error {
			mu.Lock()
			updateOrder = append(updateOrder, "otel")
			otelComponents = comps
			mu.Unlock()
			return nil
		},
	}

	coord := &Coordinator{
		logger:           logp.NewLogger("test"),
		runtimeMgr:       fakeRuntime,
		otelMgr:          fakeOTel,
		stateBroadcaster: broadcaster.New(State{}, 64, 32),
		currentCfg: &configuration.Configuration{
			Settings: configuration.DefaultConfiguration().Settings,
		},
		state: State{
			// filestream-monitoring is currently running in process mode.
			Components: []runtime.ComponentComponentState{
				{
					Component: component.Component{
						ID:             "filestream-monitoring",
						RuntimeManager: component.ProcessRuntimeManager,
					},
					State: runtime.ComponentState{
						State: client.UnitStateHealthy,
					},
				},
			},
		},
	}

	// Model moves filestream-monitoring from process to OTel.
	model := &component.Model{
		Components: []component.Component{
			{
				ID:             "filestream-monitoring",
				RuntimeManager: component.OtelRuntimeManager,
			},
		},
	}

	coord.updateManagersWithConfig(model)

	// Both managers should have been updated: runtime gets full model (stops
	// the process component), OTel gets initial model WITHOUT the transitioning
	// component (so it's not started yet).
	mu.Lock()
	assert.Equal(t, []string{"runtime", "otel"}, updateOrder, "both managers should get initial update")
	assert.Empty(t, runtimeComponents, "runtime model should not contain the transitioning component")
	assert.Empty(t, otelComponents, "OTel initial model should exclude transitioning component")
	mu.Unlock()

	// A pending update should exist for the OTel direction.
	assert.NotNil(t, coord.pendingTransitions.toOTel, "OTel update should be pending")
	assert.True(t, coord.pendingTransitions.toOTel.waiting["filestream-monitoring"])

	// Simulate the component reaching STOPPED via the main loop.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: component.Component{
			ID:             "filestream-monitoring",
			RuntimeManager: component.ProcessRuntimeManager,
		},
		State: runtime.ComponentState{
			State: client.UnitStateStopped,
		},
	})

	// Now the OTel manager should have received the full update with the component.
	mu.Lock()
	assert.Equal(t, []string{"runtime", "otel", "otel"}, updateOrder, "OTel should get full update after component stops")
	assert.Len(t, otelComponents, 1)
	assert.Equal(t, "filestream-monitoring", otelComponents[0].ID)
	mu.Unlock()
	assert.False(t, coord.pendingTransitions.active(), "pending transitions should be cleared")
}

func TestUpdateManagersWithConfig_QueuesNewUpdateWhileTransitioning(t *testing.T) {
	var mu sync.Mutex
	var runtimeUpdates [][]string
	var otelUpdates [][]string

	fakeRuntime := &fakeRuntimeManager{
		updateCallback: func(comps []component.Component) error {
			ids := make([]string, len(comps))
			for i, c := range comps {
				ids[i] = c.ID
			}
			mu.Lock()
			runtimeUpdates = append(runtimeUpdates, ids)
			mu.Unlock()
			return nil
		},
	}
	fakeOTel := &fakeOTelManager{
		updateComponentCallback: func(comps []component.Component) error {
			ids := make([]string, len(comps))
			for i, c := range comps {
				ids[i] = c.ID
			}
			mu.Lock()
			otelUpdates = append(otelUpdates, ids)
			mu.Unlock()
			return nil
		},
	}

	coord := &Coordinator{
		logger:           logp.NewLogger("test"),
		runtimeMgr:       fakeRuntime,
		otelMgr:          fakeOTel,
		stateBroadcaster: broadcaster.New(State{}, 64, 32),
		currentCfg: &configuration.Configuration{
			Settings: configuration.DefaultConfiguration().Settings,
		},
		state: State{
			Components: []runtime.ComponentComponentState{
				{
					Component: component.Component{
						ID:             "filestream-monitoring",
						RuntimeManager: component.ProcessRuntimeManager,
					},
					State: runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
		},
	}

	// First update: moves filestream-monitoring to OTel -- transition pending.
	model1 := &component.Model{
		Components: []component.Component{
			{ID: "filestream-monitoring", RuntimeManager: component.OtelRuntimeManager},
		},
	}
	coord.updateManagersWithConfig(model1)
	assert.True(t, coord.pendingTransitions.active(), "first update should be pending")

	// Second update arrives while transition is in progress -- queued.
	model2 := &component.Model{
		Components: []component.Component{
			{ID: "filestream-monitoring", RuntimeManager: component.ProcessRuntimeManager},
		},
	}
	coord.updateManagersWithConfig(model2)
	assert.True(t, coord.pendingTransitions.active(), "pending transitions should still be active")
	assert.NotNil(t, coord.queuedModel, "new model should be queued")

	mu.Lock()
	// Only the first model's current updates should have been applied.
	assert.Len(t, runtimeUpdates, 1, "only first model's runtime update")
	assert.Len(t, otelUpdates, 1, "only first model's otel update")
	mu.Unlock()

	// Complete the first transition — component stops.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: component.Component{
			ID:             "filestream-monitoring",
			RuntimeManager: component.ProcessRuntimeManager,
		},
		State: runtime.ComponentState{State: client.UnitStateStopped},
	})

	// First transition's deferred update fires, then the queued model is
	// applied. The queued model moves filestream back to process, which is
	// a no-transition update (it's now in OTel from the first transition's
	// deferred update, so moving to process is a new transition).
	assert.Nil(t, coord.queuedModel, "queued model should be consumed")

	mu.Lock()
	// We expect multiple updates as both the deferred apply and queued model
	// are processed.
	assert.Greater(t, len(runtimeUpdates), 1, "runtime should have received additional updates")
	assert.Greater(t, len(otelUpdates), 1, "otel should have received additional updates")
	mu.Unlock()
}

func TestUpdateManagersWithConfig_NoTransition_UpdatesBothImmediately(t *testing.T) {
	var mu sync.Mutex
	var updateOrder []string

	fakeRuntime := &fakeRuntimeManager{
		updateCallback: func(comps []component.Component) error {
			mu.Lock()
			updateOrder = append(updateOrder, "runtime")
			mu.Unlock()
			return nil
		},
	}
	fakeOTel := &fakeOTelManager{
		updateComponentCallback: func(comps []component.Component) error {
			mu.Lock()
			updateOrder = append(updateOrder, "otel")
			mu.Unlock()
			return nil
		},
	}

	coord := &Coordinator{
		logger:           logp.NewLogger("test"),
		runtimeMgr:       fakeRuntime,
		otelMgr:          fakeOTel,
		stateBroadcaster: broadcaster.New(State{}, 64, 32),
		currentCfg: &configuration.Configuration{
			Settings: configuration.DefaultConfiguration().Settings,
		},
		state: State{},
	}

	// No components transitioning between runtimes.
	model := &component.Model{
		Components: []component.Component{
			{
				ID:             "some-process-component",
				RuntimeManager: component.ProcessRuntimeManager,
			},
			{
				ID:             "some-otel-component",
				RuntimeManager: component.OtelRuntimeManager,
			},
		},
	}

	coord.updateManagersWithConfig(model)

	mu.Lock()
	assert.Equal(t, []string{"runtime", "otel"}, updateOrder, "both managers should be updated immediately")
	mu.Unlock()
	assert.False(t, coord.pendingTransitions.active(), "no pending transitions")
}

func TestUpdateManagersWithConfig_DefersRuntimeDuringOTelToProcessTransition(t *testing.T) {
	var mu sync.Mutex
	var updateOrder []string
	var runtimeComponents []component.Component

	fakeRuntime := &fakeRuntimeManager{
		updateCallback: func(comps []component.Component) error {
			mu.Lock()
			updateOrder = append(updateOrder, "runtime")
			runtimeComponents = comps
			mu.Unlock()
			return nil
		},
	}
	fakeOTel := &fakeOTelManager{
		updateComponentCallback: func(comps []component.Component) error {
			mu.Lock()
			updateOrder = append(updateOrder, "otel")
			mu.Unlock()
			return nil
		},
	}

	coord := &Coordinator{
		logger:           logp.NewLogger("test"),
		runtimeMgr:       fakeRuntime,
		otelMgr:          fakeOTel,
		stateBroadcaster: broadcaster.New(State{}, 64, 32),
		currentCfg: &configuration.Configuration{
			Settings: configuration.DefaultConfiguration().Settings,
		},
		state: State{
			// filestream-monitoring is currently running in OTel mode.
			Components: []runtime.ComponentComponentState{
				{
					Component: component.Component{
						ID:             "filestream-monitoring",
						RuntimeManager: component.OtelRuntimeManager,
					},
					State: runtime.ComponentState{
						State: client.UnitStateHealthy,
					},
				},
			},
		},
	}

	// Model moves filestream-monitoring from OTel to process.
	model := &component.Model{
		Components: []component.Component{
			{
				ID:             "filestream-monitoring",
				RuntimeManager: component.ProcessRuntimeManager,
			},
		},
	}

	coord.updateManagersWithConfig(model)

	// Both managers should have been updated: OTel gets full model (stops the
	// receiver), runtime gets initial model WITHOUT the transitioning component.
	mu.Lock()
	assert.Equal(t, []string{"runtime", "otel"}, updateOrder, "both managers should get initial update")
	assert.Empty(t, runtimeComponents, "runtime initial model should exclude transitioning component")
	mu.Unlock()

	// A pending update should exist for the process direction.
	assert.NotNil(t, coord.pendingTransitions.toProcess, "runtime update should be pending")
	assert.True(t, coord.pendingTransitions.toProcess.waiting["filestream-monitoring"])

	// Simulate the OTel component reaching STOPPED.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: component.Component{
			ID:             "filestream-monitoring",
			RuntimeManager: component.OtelRuntimeManager,
		},
		State: runtime.ComponentState{
			State: client.UnitStateStopped,
		},
	})

	// Now the runtime manager should have received the full update with the component.
	mu.Lock()
	assert.Equal(t, []string{"runtime", "otel", "runtime"}, updateOrder, "runtime should get full update after OTel component stops")
	assert.Len(t, runtimeComponents, 1)
	assert.Equal(t, "filestream-monitoring", runtimeComponents[0].ID)
	mu.Unlock()
	assert.False(t, coord.pendingTransitions.active(), "pending transitions should be cleared")
}

func TestUpdateManagersWithConfig_BidirectionalTransition(t *testing.T) {
	// Two components swap runtimes in the same config change:
	//   filestream-monitoring: process to OTel
	//   system/metrics-default: OTel to process

	var mu sync.Mutex
	var runtimeUpdates [][]string // component IDs per runtime Update call
	var otelUpdates [][]string    // component IDs per OTel Update call

	fakeRuntime := &fakeRuntimeManager{
		updateCallback: func(comps []component.Component) error {
			ids := make([]string, len(comps))
			for i, c := range comps {
				ids[i] = c.ID
			}
			mu.Lock()
			runtimeUpdates = append(runtimeUpdates, ids)
			mu.Unlock()
			return nil
		},
	}
	fakeOTel := &fakeOTelManager{
		updateComponentCallback: func(comps []component.Component) error {
			ids := make([]string, len(comps))
			for i, c := range comps {
				ids[i] = c.ID
			}
			mu.Lock()
			otelUpdates = append(otelUpdates, ids)
			mu.Unlock()
			return nil
		},
	}

	coord := &Coordinator{
		logger:           logp.NewLogger("test"),
		runtimeMgr:       fakeRuntime,
		otelMgr:          fakeOTel,
		stateBroadcaster: broadcaster.New(State{}, 64, 32),
		currentCfg: &configuration.Configuration{
			Settings: configuration.DefaultConfiguration().Settings,
		},
		state: State{
			Components: []runtime.ComponentComponentState{
				{
					Component: component.Component{
						ID:             "filestream-monitoring",
						RuntimeManager: component.ProcessRuntimeManager,
					},
					State: runtime.ComponentState{State: client.UnitStateHealthy},
				},
				{
					Component: component.Component{
						ID:             "system/metrics-default",
						RuntimeManager: component.OtelRuntimeManager,
					},
					State: runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
		},
	}

	// New model swaps both components' runtimes.
	model := &component.Model{
		Components: []component.Component{
			{
				ID:             "filestream-monitoring",
				RuntimeManager: component.OtelRuntimeManager,
			},
			{
				ID:             "system/metrics-default",
				RuntimeManager: component.ProcessRuntimeManager,
			},
		},
	}

	coord.updateManagersWithConfig(model)

	// Both managers should get initial updates EXCLUDING the transitioning
	// components. Runtime gets system/metrics excluded, OTel gets filestream excluded.
	mu.Lock()
	require.Len(t, runtimeUpdates, 1, "runtime should have 1 initial update")
	assert.Empty(t, runtimeUpdates[0], "runtime initial update should exclude system/metrics-default")
	require.Len(t, otelUpdates, 1, "otel should have 1 initial update")
	assert.Empty(t, otelUpdates[0], "otel initial update should exclude filestream-monitoring")
	mu.Unlock()

	// Both directions should be pending.
	assert.NotNil(t, coord.pendingTransitions.toOTel, "toOTel should be pending")
	assert.NotNil(t, coord.pendingTransitions.toProcess, "toProcess should be pending")

	// Stop process component (filestream-monitoring) — triggers OTel full update.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: component.Component{
			ID:             "filestream-monitoring",
			RuntimeManager: component.ProcessRuntimeManager,
		},
		State: runtime.ComponentState{State: client.UnitStateStopped},
	})

	mu.Lock()
	require.Len(t, otelUpdates, 2, "otel should have 2 updates after filestream stops")
	assert.Equal(t, []string{"filestream-monitoring"}, otelUpdates[1])
	require.Len(t, runtimeUpdates, 1, "runtime should still have 1 update")
	mu.Unlock()
	assert.Nil(t, coord.pendingTransitions.toOTel, "toOTel should be cleared")
	assert.NotNil(t, coord.pendingTransitions.toProcess, "toProcess should still be pending")

	// Stop OTel component (system/metrics-default) — triggers runtime full update.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: component.Component{
			ID:             "system/metrics-default",
			RuntimeManager: component.OtelRuntimeManager,
		},
		State: runtime.ComponentState{State: client.UnitStateStopped},
	})

	mu.Lock()
	require.Len(t, runtimeUpdates, 2, "runtime should have 2 updates after system/metrics stops")
	assert.Equal(t, []string{"system/metrics-default"}, runtimeUpdates[1])
	mu.Unlock()
	assert.False(t, coord.pendingTransitions.active(), "all pending transitions should be cleared")
}

func TestUpdateManagersWithConfig_TimeoutForceAppliesPendingTransitions(t *testing.T) {
	// Override the timeout to something tiny so the test doesn't wait.
	orig := transitionTimeout
	transitionTimeout = 1 * time.Millisecond
	t.Cleanup(func() { transitionTimeout = orig })

	var mu sync.Mutex
	var otelUpdates int

	fakeRuntime := &fakeRuntimeManager{
		updateCallback: func(comps []component.Component) error { return nil },
	}
	fakeOTel := &fakeOTelManager{
		updateComponentCallback: func(comps []component.Component) error {
			mu.Lock()
			otelUpdates++
			mu.Unlock()
			return nil
		},
	}

	coord := &Coordinator{
		logger:           logp.NewLogger("test"),
		runtimeMgr:       fakeRuntime,
		otelMgr:          fakeOTel,
		stateBroadcaster: broadcaster.New(State{}, 64, 32),
		currentCfg: &configuration.Configuration{
			Settings: configuration.DefaultConfiguration().Settings,
		},
		state: State{
			Components: []runtime.ComponentComponentState{
				{
					Component: component.Component{
						ID:             "filestream-monitoring",
						RuntimeManager: component.ProcessRuntimeManager,
					},
					State: runtime.ComponentState{State: client.UnitStateHealthy},
				},
			},
		},
	}

	// Trigger a process-to-OTel transition.
	model := &component.Model{
		Components: []component.Component{
			{ID: "filestream-monitoring", RuntimeManager: component.OtelRuntimeManager},
		},
	}
	coord.updateManagersWithConfig(model)
	assert.True(t, coord.pendingTransitions.active(), "transition should be pending")

	mu.Lock()
	initialOTelUpdates := otelUpdates
	mu.Unlock()

	// Do NOT send a STOPPED event. Wait for the timeout to expire.
	time.Sleep(5 * time.Millisecond)

	// Verify the deadline has expired and force-apply, simulating what
	// runLoopIteration does at the end of each iteration.
	assert.True(t, coord.pendingTransitions.expired(), "deadline should have expired")
	coord.forceApplyPendingTransitions()

	// The deferred OTel update should have been force-applied.
	assert.False(t, coord.pendingTransitions.active(), "transitions should be cleared after timeout")
	mu.Lock()
	assert.Greater(t, otelUpdates, initialOTelUpdates, "OTel update should have been force-applied")
	mu.Unlock()
}
