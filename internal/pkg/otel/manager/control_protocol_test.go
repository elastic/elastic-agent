// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package manager

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap"
	gproto "google.golang.org/protobuf/proto"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/otel/translate"
	"github.com/elastic/elastic-agent/internal/pkg/otel/unitserver"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
)

func TestInjectControlProtocolConnections(t *testing.T) {
	log, _ := loggertest.New("test")
	unitServer, err := unitserver.New(log, "unix://"+filepath.Join(t.TempDir(), "units.sock"), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	m := &OTelManager{unitServer: unitServer}

	comp := func(schedule string) component.Component {
		return component.Component{
			ID:             "synthetics/tcp-default",
			RuntimeManager: component.OtelRuntimeManager,
			InputSpec: &component.InputRuntimeSpec{
				BinaryName: "elastic-otel-collector",
				Spec: component.InputSpec{
					Name:                 "synthetics/tcp",
					Command:              &component.CommandSpec{Args: []string{"heartbeat"}},
					SingleReceiver:       true,
					ControlProtocolUnits: true,
				},
			},
			Units: []component.Unit{{
				ID:     "monitor-a",
				Type:   client.UnitTypeInput,
				Config: component.MustExpectedConfig(map[string]any{"type": "synthetics/tcp", "schedule": schedule}),
			}},
		}
	}
	otherComp := component.Component{ID: "filestream-default", RuntimeManager: component.OtelRuntimeManager}

	secret := func(components []component.Component) string {
		unitServer.Update(controlProtocolComponents(components))
		conf := confmap.New()
		require.NoError(t, m.injectControlProtocolConnections(conf, components))
		receiverID, err := translate.GetControlProtocolReceiverID(&components[0])
		require.NoError(t, err)
		// only the receiver of the component with control protocol units gets connection info
		receivers, err := conf.Sub("receivers")
		require.NoError(t, err)
		assert.Len(t, receivers.ToStringMap(), 1)
		value, ok := conf.Get("receivers::" + receiverID.String() + "::management::agent::connection_secret").(string)
		require.True(t, ok, "no connection secret in %v", conf.ToStringMap())
		return value
	}

	first := secret([]component.Component{comp("@every 1m"), otherComp})
	decoded, err := base64.StdEncoding.DecodeString(first)
	require.NoError(t, err)
	var startUpInfo proto.StartUpInfo
	require.NoError(t, gproto.Unmarshal(decoded, &startUpInfo))
	assert.NotEmpty(t, startUpInfo.Token)
	assert.NotEmpty(t, startUpInfo.PeerKey)

	// Changing the units keeps the connection info, so the receiver config stays the same.
	assert.Equal(t, first, secret([]component.Component{comp("@every 5m"), otherComp}))
}

// The connection info must reach the receiver in the config the manager sends to
// the collector, alongside the receiver's own config.
func TestBuildMergedConfigInjectsControlProtocolConnections(t *testing.T) {
	pathstest.SetTop(t, t.TempDir())

	log, _ := loggertest.New("test")
	unitServer, err := unitserver.New(log, "unix://"+filepath.Join(t.TempDir(), "units.sock"), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	m := &OTelManager{healthCheckExtComponentID: "healthcheckv2/test", unitServer: unitServer}

	comp := component.Component{
		ID:             "synthetics/tcp-default",
		InputType:      "synthetics/tcp",
		OutputType:     "elasticsearch",
		OutputName:     "default",
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec: &component.InputRuntimeSpec{
			BinaryName: "elastic-otel-collector",
			Spec: component.InputSpec{
				Name:                 "synthetics/tcp",
				Command:              &component.CommandSpec{Args: []string{"heartbeat"}},
				SingleReceiver:       true,
				ControlProtocolUnits: true,
			},
		},
		Units: []component.Unit{
			{
				ID:     "synthetics/tcp-default-monitor-a",
				Type:   client.UnitTypeInput,
				Config: component.MustExpectedConfig(map[string]any{"id": "monitor-a", "type": "synthetics/tcp"}),
			},
			{
				ID:   "synthetics/tcp-default",
				Type: client.UnitTypeOutput,
				Config: component.MustExpectedConfig(map[string]any{
					"type":  "elasticsearch",
					"hosts": []any{"localhost:9200"},
				}),
			},
		},
	}
	components := []component.Component{comp}
	// The config is built before the units are delivered, so registering the
	// components must be enough.
	unitServer.Register(components)

	result, err := m.buildMergedConfig(ConfigUpdate{Components: components}, &info.AgentInfo{}, logp.NewNopLogger())
	require.NoError(t, err)
	require.NotNil(t, result)

	receiverID, err := translate.GetControlProtocolReceiverID(&comp)
	require.NoError(t, err)
	receiverKey := "receivers::" + receiverID.String()
	secret, ok := result.Get(receiverKey + "::management::agent::connection_secret").(string)
	require.True(t, ok, "no connection secret for %s in %v", receiverID, result.ToStringMap()["receivers"])
	assert.NotEmpty(t, secret)
	assert.True(t, result.IsSet(receiverKey+"::heartbeat"), "the receiver should keep its own config")
}

// If the unit server can't start, the receiver config must still get its
// connection info, for when the server starts.
func TestRegisterWithUnitServerStartError(t *testing.T) {
	log, _ := loggertest.New("test")
	// A socket under a regular file can't be created.
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	unitServer, err := unitserver.New(log, "unix://"+filepath.Join(file, "units.sock"), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	m := &OTelManager{unitServer: unitServer, managerLogger: log}

	comp := component.Component{
		ID:             "synthetics/tcp-default",
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec: &component.InputRuntimeSpec{
			Spec: component.InputSpec{SingleReceiver: true, ControlProtocolUnits: true},
		},
	}
	m.registerWithUnitServer(t.Context(), []component.Component{comp})
	_, err = unitServer.ConnectionInfo(comp.ID)
	assert.NoError(t, err, "the units should be kept even if the server isn't running")
}

// Only components with control protocol units are served by the unit server,
// which only starts once there is one.
func TestRegisterWithUnitServerOnlyControlProtocolComponents(t *testing.T) {
	log, _ := loggertest.New("test")
	unitServer, err := unitserver.New(log, "unix://"+filepath.Join(t.TempDir(), "units.sock"), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	m := &OTelManager{unitServer: unitServer, managerLogger: log}

	other := component.Component{ID: "filestream-default", RuntimeManager: component.OtelRuntimeManager}
	m.registerWithUnitServer(t.Context(), []component.Component{other})
	assert.False(t, m.unitServerStarted, "the server shouldn't start without components that need it")
	_, err = unitServer.ConnectionInfo(other.ID)
	assert.Error(t, err, "other components shouldn't be registered")

	comp := component.Component{
		ID:             "synthetics/tcp-default",
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec: &component.InputRuntimeSpec{
			Spec: component.InputSpec{SingleReceiver: true, ControlProtocolUnits: true},
		},
	}
	m.registerWithUnitServer(t.Context(), []component.Component{comp, other})
	assert.True(t, m.unitServerStarted)
	_, err = unitServer.ConnectionInfo(comp.ID)
	assert.NoError(t, err)
	_, err = unitServer.ConnectionInfo(other.ID)
	assert.Error(t, err, "other components shouldn't be registered")
	assert.Equal(t, []component.Component{comp}, controlProtocolComponents([]component.Component{other, comp}))
}

// When what the unit server applies to component states changes, the manager
// has the collector report its status again, so the component states are
// emitted with it.
func TestUnitServerStatusChangeFetchesCollectorStatus(t *testing.T) {
	pathstest.SetTop(t, t.TempDir())
	log, _ := loggertest.New("test")
	fetches := make(chan struct{}, 10)
	execution := &fetchRecordingExecution{mockExecution: &mockExecution{}, fetches: fetches}
	factory := func(string, string, int) (collectorExecution, error) { return execution, nil }
	mgr, err := NewOTelManager(log, logp.InfoLevel, log, &info.AgentInfo{}, nil, configuration.DefaultGRPCConfig(), time.Second, factory, true)
	require.NoError(t, err)
	mgr.recoveryTimer = newRestarterNoop()
	// No receiver checks in, so the missed check-ins change after a period.
	mgr.unitServer, err = unitserver.New(log, "unix://"+filepath.Join(t.TempDir(), "units.sock"), &info.AgentInfo{}, 1024*1024,
		unitserver.WithCheckinPeriod(50*time.Millisecond))
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		assert.ErrorIs(t, mgr.Run(ctx), context.Canceled)
	}()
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

	comp := component.Component{
		ID:             "synthetics/tcp-default",
		InputType:      "synthetics/tcp",
		OutputType:     "elasticsearch",
		OutputName:     "default",
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec: &component.InputRuntimeSpec{
			BinaryName: "elastic-otel-collector",
			Spec: component.InputSpec{
				Name:                 "synthetics/tcp",
				Command:              &component.CommandSpec{Args: []string{"heartbeat"}},
				SingleReceiver:       true,
				ControlProtocolUnits: true,
			},
		},
		Units: []component.Unit{
			{
				ID:     "synthetics/tcp-default-monitor-a",
				Type:   client.UnitTypeInput,
				Config: component.MustExpectedConfig(map[string]any{"id": "monitor-a", "type": "synthetics/tcp"}),
			},
			{
				ID:     "synthetics/tcp-default",
				Type:   client.UnitTypeOutput,
				Config: component.MustExpectedConfig(map[string]any{"type": "elasticsearch", "hosts": []any{"localhost:9200"}}),
			},
		},
	}
	mgr.Update(ConfigUpdate{AgentLogLevel: logp.InfoLevel, Components: []component.Component{comp}})

	select {
	case <-fetches:
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the manager should have the collector report its status when the unit server's status changes")
	}
}

// fetchRecordingExecution records the forced status fetches of the collectors
// it starts.
type fetchRecordingExecution struct {
	*mockExecution
	fetches chan<- struct{}
}

func (e *fetchRecordingExecution) startCollector(
	ctx context.Context,
	agentLogger *logger.Logger,
	collectorLogger *logger.Logger,
	collectorLevel logp.Level,
	cfg *confmap.Conf,
	errCh chan error,
	statusCh chan *status.AggregateStatus,
	forceFetchStatusCh chan struct{},
) (collectorHandle, error) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-forceFetchStatusCh:
				e.fetches <- struct{}{}
			}
		}
	}()
	return e.mockExecution.startCollector(ctx, agentLogger, collectorLogger, collectorLevel, cfg, errCh, statusCh, forceFetchStatusCh)
}

// The unit server applies the agent's control protocol settings, as the runtime
// manager's server does.
func TestNewOTelManagerAppliesGRPCConfig(t *testing.T) {
	log, _ := loggertest.New("test")
	factory := func(string, string, int) (collectorExecution, error) { return &mockExecution{}, nil }
	grpcConfig := configuration.DefaultGRPCConfig()
	grpcConfig.MaxMsgSize = 1234
	mgr, err := NewOTelManager(log, logp.InfoLevel, log, &info.AgentInfo{}, nil, grpcConfig, time.Second, factory, true)
	require.NoError(t, err)

	comp := component.Component{
		ID:             "synthetics/tcp-default",
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec: &component.InputRuntimeSpec{
			Spec: component.InputSpec{SingleReceiver: true, ControlProtocolUnits: true},
		},
	}
	mgr.unitServer.Register([]component.Component{comp})
	connInfo, err := mgr.unitServer.ConnectionInfo(comp.ID)
	require.NoError(t, err)
	var startUpInfo proto.StartUpInfo
	require.NoError(t, gproto.Unmarshal(connInfo, &startUpInfo))
	assert.EqualValues(t, 1234, startUpInfo.GetMaxMessageSize())
}
