// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package unitserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	gproto "google.golang.org/protobuf/proto"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/client/chunk"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/core/authority"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	v2client "github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/ipc"
	"github.com/elastic/elastic-agent/pkg/utils"
)

// testAddress returns an address for a test server: a Unix socket in a
// temporary directory, or a named pipe on Windows.
func testAddress(t *testing.T) string {
	dir := t.TempDir()
	// a named pipe is named after the ID alone, so it must be unique
	return utils.SocketURLWithFallback(dir, dir)
}

func controlProtocolComponent(id string, schedule string) component.Component {
	return component.Component{
		ID:             id,
		RuntimeManager: component.OtelRuntimeManager,
		InputSpec:      &component.InputRuntimeSpec{},
		Units: []component.Unit{
			{
				ID:     "monitor-a",
				Type:   client.UnitTypeInput,
				Config: component.MustExpectedConfig(map[string]any{"type": "synthetics/tcp", "schedule": schedule}),
			},
			{
				ID:     "output",
				Type:   client.UnitTypeOutput,
				Config: component.MustExpectedConfig(map[string]any{"type": "elasticsearch"}),
			},
		},
	}
}

func TestServer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	log, _ := loggertest.New("unitserver")
	address := testAddress(t)
	s, err := New(log, address, &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	s.Start(ctx)

	// The server listens as soon as Start returns, so a receiver started after
	// it never finds the socket missing.
	conn, err := v2client.Dialer(t.Context(), address)
	require.NoError(t, err, "the server should be listening when Start returns")
	require.NoError(t, conn.Close())

	// Components the server doesn't serve have no connection info.
	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 1m")})
	_, err = s.ConnectionInfo("filestream-default")
	require.Error(t, err)

	// A client without the component's credentials gets nothing.
	assertRejected(t, address, "synthetics-default")

	// The receiver connects with the connection info, as a beat process does.
	connInfo, err := s.ConnectionInfo("synthetics-default")
	require.NoError(t, err)
	agentClient, _, err := client.NewV2FromReader(bytes.NewReader(connInfo), client.VersionInfo{Name: "test"})
	require.NoError(t, err)
	require.NoError(t, agentClient.Start(ctx))
	drainCtx, stopDrain := context.WithCancel(t.Context())
	changes := drain(drainCtx, t, agentClient)
	defer func() {
		// stop the client while its channels are still drained
		agentClient.Stop()
		stopDrain()
	}()

	assert.Eventually(t, func() bool {
		s.mx.Lock()
		defer s.mx.Unlock()
		return !s.components["synthetics-default"].lastCheckin.IsZero()
	}, 10*time.Second, 10*time.Millisecond, "the receiver's check-in should be recorded")

	units := map[string]*client.Unit{}
	for range 2 {
		change := waitForChange(t, changes)
		require.Equal(t, client.UnitChangedAdded, change.Type)
		units[change.Unit.ID()] = change.Unit
	}
	require.Contains(t, units, "monitor-a")
	require.Contains(t, units, "output")
	assert.Equal(t, "@every 1m", units["monitor-a"].Expected().Config.Source.AsMap()["schedule"])

	// Changing the input sends only that unit as modified.
	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 5m")})
	change := waitForChange(t, changes)
	assert.Equal(t, client.UnitChangedModified, change.Type)
	assert.Equal(t, "monitor-a", change.Unit.ID())
	assert.Equal(t, "@every 5m", change.Unit.Expected().Config.Source.AsMap()["schedule"])

	// Removing the component removes its units.
	s.Update(nil)
	for range 2 {
		assert.Equal(t, client.UnitChangedRemoved, waitForChange(t, changes).Type)
	}
}

// If the server can't start listening, Start logs the error, and the server
// keeps trying in the background.
func TestServerStartError(t *testing.T) {
	log, logs := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	s.createListener = func(*logger.Logger, string) (net.Listener, error) {
		return nil, errors.New("can't listen")
	}
	s.Start(t.Context())
	s.mx.Lock()
	assert.False(t, s.serving)
	s.mx.Unlock()
	failures := logs.FilterMessageSnippet("Failed to start the unit server, will retry").All()
	require.Len(t, failures, 1, "the failure should be logged")
	assert.Contains(t, failures[0].Message, "can't listen")
}

// A component whose receiver doesn't check in is degraded, and fails with all
// its units after runtime.MaxCheckinMisses check-ins, as a beat process would.
// A server that can't start keeps trying, and says so in the status meanwhile.
func TestApplyStatus(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	const period = 50 * time.Millisecond
	address := testAddress(t)
	s, err := New(log, address, &info.AgentInfo{}, 1024, WithCheckinPeriod(period))
	require.NoError(t, err)
	// The server can't listen until canListen is set.
	var canListen atomic.Bool
	s.createListener = func(log *logger.Logger, address string) (net.Listener, error) {
		if !canListen.Load() {
			return nil, errors.New("can't listen")
		}
		return ipc.CreateListener(log, address)
	}

	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	// a component the server doesn't serve
	other := component.Component{ID: "filestream-default"}
	s.Update([]component.Component{comp})
	s.Start(t.Context())

	// The collector reports both components as healthy.
	healthy := func(comp component.Component) runtime.ComponentComponentState {
		units := make(map[runtime.ComponentUnitKey]runtime.ComponentUnitState)
		for _, unit := range comp.Units {
			units[runtime.ComponentUnitKey{UnitID: unit.ID, UnitType: unit.Type}] = runtime.ComponentUnitState{State: client.UnitStateHealthy}
		}
		return runtime.ComponentComponentState{
			Component: comp,
			State:     runtime.ComponentState{State: client.UnitStateHealthy, Message: "Healthy", Units: units},
		}
	}
	// status waits for the status to change, and returns what it applies to
	// the component.
	status := func() runtime.ComponentState {
		select {
		case <-s.StatusChanged():
		case <-time.After(10 * time.Second):
			require.FailNow(t, "timed out waiting for a status change")
		}
		states := []runtime.ComponentComponentState{healthy(comp), healthy(other)}
		s.ApplyStatus(states)
		assert.Equal(t, healthy(other), states[1], "other components should be left as they are")
		return states[0].State
	}
	// statusUntil waits for the component to be in the given state.
	statusUntil := func(state client.UnitState) runtime.ComponentState {
		for {
			if st := status(); st.State == state {
				return st
			}
		}
	}

	degraded := statusUntil(client.UnitStateDegraded)
	assert.Contains(t, degraded.Message, "Degraded: the receiver missed")
	assert.Contains(t, degraded.Message, "failed to start serving its units", "the message should say why the receiver can't check in")
	assert.Equal(t, healthy(comp).State.Units, degraded.Units, "only the component should be degraded")

	failed := statusUntil(client.UnitStateFailed)
	assert.Contains(t, failed.Message, "the receiver missed 3 check-ins")
	require.Len(t, failed.Units, 2)
	for key, unit := range failed.Units {
		assert.Equal(t, client.UnitStateFailed, unit.State, "unit %s should fail with the component", key.UnitID)
		assert.Equal(t, failed.Message, unit.Message)
	}

	// Once it can, the server starts by itself, and the status no longer
	// mentions the start error.
	canListen.Store(true)
	started := status()
	assert.Equal(t, client.UnitStateFailed, started.State, "the receiver still hasn't checked in")
	assert.NotContains(t, started.Message, "failed to start serving")
	conn, err := v2client.Dialer(t.Context(), address)
	require.NoError(t, err, "the server should be listening")
	require.NoError(t, conn.Close())

	// A receiver that checks in is no longer reported.
	go func() {
		for {
			s.checkedIn(comp.ID)
			select {
			case <-t.Context().Done():
				return
			case <-time.After(period / 5):
			}
		}
	}()
	statusUntil(client.UnitStateHealthy)
	states := []runtime.ComponentComponentState{healthy(comp)}
	s.ApplyStatus(states)
	assert.Equal(t, healthy(comp), states[0], "a receiver that checks in should leave the state as it is")
}

// As for beat processes, a unit's config is only sent if the receiver doesn't
// have it yet, for example when it reconnects.
func TestCheckinV2OmitsAppliedConfigs(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	s.Update([]component.Component{comp})

	// The receiver reconnects with all the configs it was sent before.
	s.mx.Lock()
	cu := s.components[comp.ID]
	reconnect := &proto.CheckinObserved{Token: cu.token}
	for _, unit := range cu.units {
		reconnect.Units = append(reconnect.Units, &proto.UnitObserved{Id: unit.Id, Type: unit.Type, ConfigStateIdx: unit.ConfigStateIdx})
	}
	s.mx.Unlock()

	stream := &fakeCheckinStream{
		ctx:      t.Context(),
		observed: make(chan *proto.CheckinObserved, 1),
		expected: make(chan *proto.CheckinExpected, 10),
	}
	stream.observed <- reconnect
	done := make(chan error, 1)
	go func() { done <- s.CheckinV2(stream) }()

	// configs returns the config of each unit in the next message, nil if omitted.
	configs := func() map[string]*proto.UnitExpectedConfig {
		select {
		case msg := <-stream.expected:
			configs := make(map[string]*proto.UnitExpectedConfig)
			for _, unit := range msg.Units {
				configs[unit.Id] = unit.Config
			}
			return configs
		case <-time.After(10 * time.Second):
			require.FailNow(t, "timed out waiting for expected units")
			return nil
		}
	}

	assert.Equal(t, map[string]*proto.UnitExpectedConfig{"monitor-a": nil, "output": nil}, configs(),
		"the receiver should be sent its units without the configs it has")

	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 5m")})
	changed := configs()
	require.Len(t, changed, 2, "every expected unit should still be sent")
	assert.Nil(t, changed["output"], "the receiver already has the output config")
	require.NotNil(t, changed["monitor-a"], "the changed config should be sent")
	assert.Equal(t, "@every 5m", changed["monitor-a"].Source.AsMap()["schedule"])

	close(stream.observed)
	// as for the runtime manager, a stream the receiver closes ends normally
	assert.NoError(t, <-done)
}

// Missed check-ins don't hide failures that are already reported, as they're
// more specific: the collector failing to start, or a unit's config error.
func TestApplyStatusKeepsFailures(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	comp.Units = append(comp.Units, component.Unit{
		ID:   "monitor-b",
		Type: client.UnitTypeInput,
		Err:  errors.New("invalid monitor config"),
	})
	s.Update([]component.Component{comp})
	s.mx.Lock()
	s.components[comp.ID].missedCheckins = runtime.MaxCheckinMisses
	s.mx.Unlock()

	monitorA := runtime.ComponentUnitKey{UnitID: "monitor-a", UnitType: client.UnitTypeInput}
	monitorB := runtime.ComponentUnitKey{UnitID: "monitor-b", UnitType: client.UnitTypeInput}
	output := runtime.ComponentUnitKey{UnitID: "output", UnitType: client.UnitTypeOutput}
	failure := runtime.ComponentUnitState{State: client.UnitStateFailed, Message: "Failed: cannot start pipelines: boom"}

	t.Run("collector failed", func(t *testing.T) {
		states := []runtime.ComponentComponentState{{
			Component: comp,
			State: runtime.ComponentState{
				State:   client.UnitStateFailed,
				Message: failure.Message,
				Units:   map[runtime.ComponentUnitKey]runtime.ComponentUnitState{monitorA: failure, monitorB: failure, output: failure},
			},
		}}
		s.ApplyStatus(states)
		state := states[0].State
		assert.Equal(t, failure.Message, state.Message, "the collector's failure should be kept")
		assert.Equal(t, failure, state.Units[monitorA])
		assert.Equal(t, failure, state.Units[output])
		assert.Equal(t, runtime.ComponentUnitState{State: client.UnitStateFailed, Message: "invalid monitor config"}, state.Units[monitorB],
			"a unit's config error should be kept")
	})

	t.Run("collector healthy", func(t *testing.T) {
		healthy := runtime.ComponentUnitState{State: client.UnitStateHealthy}
		states := []runtime.ComponentComponentState{{
			Component: comp,
			State: runtime.ComponentState{
				State:   client.UnitStateHealthy,
				Message: "Healthy",
				Units:   map[runtime.ComponentUnitKey]runtime.ComponentUnitState{monitorA: healthy, output: healthy},
			},
		}}
		s.ApplyStatus(states)
		state := states[0].State
		missed := "Failed: the receiver missed 3 check-ins"
		assert.Equal(t, client.UnitStateFailed, state.State)
		assert.Equal(t, missed, state.Message)
		assert.Equal(t, runtime.ComponentUnitState{State: client.UnitStateFailed, Message: missed}, state.Units[monitorA])
		assert.Equal(t, runtime.ComponentUnitState{State: client.UnitStateFailed, Message: missed}, state.Units[output])
		assert.Equal(t, runtime.ComponentUnitState{State: client.UnitStateFailed, Message: "invalid monitor config"}, state.Units[monitorB],
			"a unit's config error should be kept")
	})
}

// standaloneAgent is an agent that isn't managed by Fleet.
type standaloneAgent struct{ *info.AgentInfo }

func (standaloneAgent) IsStandalone() bool { return true }

// As in the connection info the runtime manager gives beat processes, the
// agent info includes whether the agent is managed by Fleet.
func TestConnectionInfoAgentMode(t *testing.T) {
	for name, tc := range map[string]struct {
		agent info.Agent
		mode  proto.AgentManagedMode
	}{
		"managed":    {agent: &info.AgentInfo{}, mode: proto.AgentManagedMode_MANAGED},
		"standalone": {agent: standaloneAgent{&info.AgentInfo{}}, mode: proto.AgentManagedMode_STANDALONE},
	} {
		t.Run(name, func(t *testing.T) {
			log, _ := loggertest.New("unitserver")
			s, err := New(log, testAddress(t), tc.agent, 1024)
			require.NoError(t, err)
			comp := controlProtocolComponent("synthetics-default", "@every 1m")
			s.Update([]component.Component{comp})

			connInfo, err := s.ConnectionInfo(comp.ID)
			require.NoError(t, err)
			var startUpInfo proto.StartUpInfo
			require.NoError(t, gproto.Unmarshal(connInfo, &startUpInfo))
			assert.Equal(t, tc.mode, startUpInfo.GetAgentInfo().GetMode())
		})
	}
}

// As the runtime manager does, the expected state carries the agent info of the
// component model, and changing it sends the expected state again.
func TestCheckinV2SendsComponentAgentInfo(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	withAgentInfo := func(tags ...string) component.Component {
		comp := controlProtocolComponent("synthetics-default", "@every 1m")
		comp.AgentInfo = &proto.AgentInfo{Id: "agent-id", Mode: proto.AgentManagedMode_STANDALONE, Tags: tags}
		return comp
	}
	s.Update([]component.Component{withAgentInfo("a")})

	s.mx.Lock()
	token := s.components["synthetics-default"].token
	s.mx.Unlock()
	stream := newFakeCheckinStream(t)
	stream.observed <- &proto.CheckinObserved{Token: token}
	go func() { _ = s.CheckinV2(stream) }()

	assert.Equal(t, []string{"a"}, stream.next(t).GetAgentInfo().GetTags())
	s.Update([]component.Component{withAgentInfo("b")})
	agentInfo := stream.next(t).GetAgentInfo()
	assert.Equal(t, []string{"b"}, agentInfo.GetTags())
	assert.Equal(t, proto.AgentManagedMode_STANDALONE, agentInfo.GetMode())
}

// As the runtime manager does, a stream that never sends its first check-in is
// closed, so it doesn't stay open forever.
func TestCheckinV2FirstCheckinTimeout(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	s.initialCheckinTimeout = 50 * time.Millisecond

	err = s.CheckinV2(newFakeCheckinStream(t))
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err), "unexpected error: %v", err)
}

// As the runtime manager does, a unit whose config has an error isn't
// delivered, and fails with the error, whatever the receiver reports.
func TestApplyStatusUnitErrors(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	comp.Units[0].Err = errors.New("invalid monitor config")
	s.Update([]component.Component{comp})

	s.mx.Lock()
	_, delivered := s.components[comp.ID].units[unitKey{unitType: client.UnitTypeInput, id: "monitor-a"}]
	s.mx.Unlock()
	assert.False(t, delivered, "a unit with an error shouldn't be delivered")

	inputKey := runtime.ComponentUnitKey{UnitID: "monitor-a", UnitType: client.UnitTypeInput}
	outputKey := runtime.ComponentUnitKey{UnitID: "output", UnitType: client.UnitTypeOutput}
	collectorUnits := map[runtime.ComponentUnitKey]runtime.ComponentUnitState{
		inputKey:  {State: client.UnitStateStarting, Message: "Waiting for the receiver to run this input"},
		outputKey: {State: client.UnitStateHealthy},
	}
	states := []runtime.ComponentComponentState{{
		Component: comp,
		State:     runtime.ComponentState{State: client.UnitStateHealthy, Message: "Healthy", Units: collectorUnits},
	}}
	s.ApplyStatus(states)

	state := states[0].State
	assert.Equal(t, runtime.ComponentUnitState{State: client.UnitStateFailed, Message: "invalid monitor config"}, state.Units[inputKey])
	assert.Equal(t, collectorUnits[outputKey], state.Units[outputKey], "other units should be left as they are")
	assert.Equal(t, client.UnitStateHealthy, state.State, "only the unit should fail")
	assert.Equal(t, client.UnitStateStarting, collectorUnits[inputKey].State, "the collector's states shouldn't be modified")
}

// Each component gets its own credentials, and a client needs both a
// certificate from the server's authority and a component's token.
func TestServerRejectsOtherCredentials(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	s.Start(t.Context())
	compA := controlProtocolComponent("synthetics-a", "@every 1m")
	compB := controlProtocolComponent("synthetics-b", "@every 1m")
	s.Update([]component.Component{compA, compB})

	startUpInfo := func(componentID string) *proto.StartUpInfo {
		connInfo, err := s.ConnectionInfo(componentID)
		require.NoError(t, err)
		var info proto.StartUpInfo
		require.NoError(t, gproto.Unmarshal(connInfo, &info))
		return &info
	}
	infoA, infoB := startUpInfo(compA.ID), startUpInfo(compB.ID)
	assert.NotEqual(t, infoA.GetToken(), infoB.GetToken(), "components should have their own tokens")
	assert.NotEqual(t, infoA.GetPeerCert(), infoB.GetPeerCert(), "components should have their own certificates")

	t.Run("valid certificate, unknown token", func(t *testing.T) {
		wrongToken := gproto.Clone(infoA).(*proto.StartUpInfo)
		wrongToken.Token = "unknown"
		err := firstClientError(t, wrongToken)
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "unexpected error: %v", err)
	})

	t.Run("certificate from another authority", func(t *testing.T) {
		otherCA, err := authority.NewCA()
		require.NoError(t, err)
		pair, err := otherCA.GeneratePair()
		require.NoError(t, err)
		foreignCert := gproto.Clone(infoA).(*proto.StartUpInfo)
		foreignCert.PeerCert = pair.Crt
		foreignCert.PeerKey = pair.Key
		assert.Error(t, firstClientError(t, foreignCert))
	})
}

// firstClientError connects a client with the connection info, and returns the
// first error it reports. The client must not get any units.
func firstClientError(t *testing.T, startUpInfo *proto.StartUpInfo) error {
	connInfo, err := gproto.Marshal(startUpInfo)
	require.NoError(t, err)
	agentClient, _, err := client.NewV2FromReader(bytes.NewReader(connInfo), client.VersionInfo{Name: "test"})
	require.NoError(t, err)
	require.NoError(t, agentClient.Start(t.Context()))

	// The client blocks until its channels are read, so read them until it
	// stops, as it keeps retrying.
	errs := make(chan error, 1)
	var gotUnits atomic.Bool
	drainCtx, stopDrain := context.WithCancel(t.Context())
	go func() {
		for {
			select {
			case <-drainCtx.Done():
				return
			case <-agentClient.UnitChanges():
				gotUnits.Store(true)
			case err := <-agentClient.Errors():
				select {
				case errs <- err:
				default:
				}
			}
		}
	}()
	defer func() {
		agentClient.Stop()
		stopDrain()
	}()

	select {
	case err := <-errs:
		assert.False(t, gotUnits.Load(), "the client shouldn't get units")
		return err
	case <-time.After(10 * time.Second):
		require.FailNow(t, "timed out waiting for the client to fail")
		return nil
	}
}

// A log level change is sent without changing the config state index, so the
// receiver doesn't apply the config again.
func TestLogLevelChangeKeepsConfigStateIdx(t *testing.T) {
	key := unitKey{unitType: client.UnitTypeInput, id: "monitor-a"}
	cu := &componentUnits{units: make(map[unitKey]*proto.UnitExpected)}
	unit := controlProtocolComponent("synthetics-default", "@every 1m").Units[0]
	require.True(t, cu.update([]component.Unit{unit}))
	idx := cu.units[key].ConfigStateIdx

	unit.LogLevel = client.UnitLogLevelDebug
	require.True(t, cu.update([]component.Unit{unit}), "a log level change should be sent")
	assert.Equal(t, idx, cu.units[key].ConfigStateIdx)
	assert.Equal(t, proto.UnitLogLevel_DEBUG, cu.units[key].LogLevel)
}

// The configs the receiver has are tracked through its check-ins, not just the
// first one.
func TestCheckinV2TracksAppliedConfigs(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 1m")})
	s.mx.Lock()
	cu := s.components["synthetics-default"]
	token := cu.token
	var observedUnits []*proto.UnitObserved
	for _, unit := range cu.units {
		observedUnits = append(observedUnits, &proto.UnitObserved{Id: unit.Id, Type: unit.Type, ConfigStateIdx: unit.ConfigStateIdx})
	}
	s.mx.Unlock()

	// The receiver connects without units, so it gets every config.
	stream := newFakeCheckinStream(t)
	stream.observed <- &proto.CheckinObserved{Token: token}
	go func() { _ = s.CheckinV2(stream) }()
	for _, unit := range stream.next(t).GetUnits() {
		assert.NotNil(t, unit.GetConfig(), "unit %s", unit.GetId())
	}

	// It then reports having them. Once the server has the check-in, a change
	// to one unit only sends that unit's config.
	stream.observed <- &proto.CheckinObserved{Token: token, Units: observedUnits}
	schedule := 0
	require.Eventually(t, func() bool {
		schedule++
		s.Update([]component.Component{controlProtocolComponent("synthetics-default", fmt.Sprintf("@every %dm", schedule+1))})
		configs := map[string]*proto.UnitExpectedConfig{}
		for _, unit := range stream.next(t).GetUnits() {
			configs[unit.GetId()] = unit.GetConfig()
		}
		require.NotNil(t, configs["monitor-a"], "the changed config should always be sent")
		return configs["output"] == nil
	}, 10*time.Second, 10*time.Millisecond, "the server should leave out the configs a later check-in reports")
}

// Features and component config concern a process, so they aren't sent, even
// if the component has them.
func TestCheckinV2SendsNothingPerProcess(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	comp.Features = &proto.Features{Fqdn: &proto.FQDNFeature{Enabled: true}}
	comp.Component = &proto.Component{Limits: &proto.ComponentLimits{GoMaxProcs: 1}}
	s.Update([]component.Component{comp})
	s.mx.Lock()
	token := s.components[comp.ID].token
	s.mx.Unlock()

	stream := newFakeCheckinStream(t)
	stream.observed <- &proto.CheckinObserved{Token: token}
	go func() { _ = s.CheckinV2(stream) }()
	msg := stream.next(t)
	assert.Nil(t, msg.GetFeatures())
	assert.Zero(t, msg.GetFeaturesIdx())
	assert.Nil(t, msg.GetComponent(), "component config, like GOMAXPROCS, would apply to the whole collector")
	assert.Zero(t, msg.GetComponentIdx())
}

// Receivers report their status through the collector, so the unit states in
// their check-ins are ignored: they neither change the status nor cause the
// units to be sent again.
func TestCheckinV2IgnoresObservedStates(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	s.Update([]component.Component{comp})
	s.mx.Lock()
	cu := s.components[comp.ID]
	failed := &proto.CheckinObserved{Token: cu.token}
	for _, unit := range cu.units {
		failed.Units = append(failed.Units, &proto.UnitObserved{
			Id: unit.Id, Type: unit.Type, ConfigStateIdx: unit.ConfigStateIdx,
			State: proto.State_FAILED, Message: "failed",
		})
	}
	s.mx.Unlock()

	stream := newFakeCheckinStream(t)
	stream.observed <- failed
	go func() { _ = s.CheckinV2(stream) }()
	stream.next(t)
	stream.observed <- failed

	// Wait for both check-ins to be received.
	require.Eventually(t, func() bool { return len(stream.observed) == 0 }, 10*time.Second, 10*time.Millisecond)
	s.updateStatus()
	healthy := runtime.ComponentComponentState{
		Component: comp,
		State:     runtime.ComponentState{State: client.UnitStateHealthy, Message: "Healthy"},
	}
	states := []runtime.ComponentComponentState{healthy}
	s.ApplyStatus(states)
	assert.Equal(t, healthy, states[0], "observed unit states shouldn't change the status")
	select {
	case msg := <-stream.expected:
		assert.Fail(t, "observed unit states shouldn't cause the units to be sent again", "got %v", msg)
	case <-time.After(200 * time.Millisecond):
	}
}

// As the runtime manager does, the expected state is chunked if the receiver
// supports it and the state doesn't fit in one message.
func TestCheckinV2Chunking(t *testing.T) {
	const maxMessageSize = 4096
	bigUnit := func(id string) component.Unit {
		return component.Unit{
			ID:   id,
			Type: client.UnitTypeInput,
			Config: component.MustExpectedConfig(map[string]any{
				"type":    "synthetics/http",
				"padding": strings.Repeat("x", maxMessageSize/2),
			}),
		}
	}
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	comp.Units = []component.Unit{bigUnit("monitor-a"), bigUnit("monitor-b")}

	for name, tc := range map[string]struct {
		supports []proto.ConnectionSupports
		opts     []Option
		messages func(t assert.TestingT, n int)
	}{
		"supported": {
			supports: []proto.ConnectionSupports{proto.ConnectionSupports_CheckinChunking},
			messages: func(t assert.TestingT, n int) { assert.Greater(t, n, 1, "the state should be chunked") },
		},
		"not supported": {
			messages: func(t assert.TestingT, n int) { assert.Equal(t, 1, n, "the state shouldn't be chunked") },
		},
		"disabled": {
			supports: []proto.ConnectionSupports{proto.ConnectionSupports_CheckinChunking},
			opts:     []Option{WithCheckinChunkingDisabled(true)},
			messages: func(t assert.TestingT, n int) { assert.Equal(t, 1, n, "the state shouldn't be chunked") },
		},
	} {
		t.Run(name, func(t *testing.T) {
			log, _ := loggertest.New("unitserver")
			s, err := New(log, testAddress(t), &info.AgentInfo{}, maxMessageSize, tc.opts...)
			require.NoError(t, err)
			s.Update([]component.Component{comp})
			s.mx.Lock()
			token := s.components[comp.ID].token
			s.mx.Unlock()

			stream := newFakeCheckinStream(t)
			stream.observed <- &proto.CheckinObserved{Token: token, Supports: tc.supports}
			go func() { _ = s.CheckinV2(stream) }()

			counting := &countingReceiver{t: t, stream: stream}
			msg, err := chunk.RecvExpected(counting)
			require.NoError(t, err)
			tc.messages(t, counting.n)
			require.Len(t, msg.GetUnits(), 2)
			for _, unit := range msg.GetUnits() {
				assert.NotNil(t, unit.GetConfig(), "unit %s", unit.GetId())
			}
		})
	}
}

// countingReceiver receives the expected state sent to a fake receiver, and
// counts the messages.
type countingReceiver struct {
	t      *testing.T
	stream *fakeCheckinStream
	n      int
}

func (r *countingReceiver) Recv() (*proto.CheckinExpected, error) {
	r.n++
	return r.stream.next(r.t), nil
}

// As for beat processes, a receiver must check in as often as its component's
// spec says, or by default as often as beat processes.
func TestCheckinPeriodFromSpec(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	const period = 50 * time.Millisecond
	withPeriod := controlProtocolComponent("synthetics-fast", "@every 1m")
	withPeriod.InputSpec.Spec.Command = &component.CommandSpec{Timeouts: component.CommandTimeoutSpec{Checkin: period}}
	withDefault := controlProtocolComponent("synthetics-default", "@every 1m")
	s.Update([]component.Component{withPeriod, withDefault})

	var defaults component.CommandTimeoutSpec
	defaults.InitDefaults()
	s.mx.Lock()
	assert.Equal(t, period, s.components[withPeriod.ID].checkinPeriod)
	assert.Equal(t, defaults.Checkin, s.components[withDefault.ID].checkinPeriod, "the default should be the one for beat processes")
	s.mx.Unlock()
	assert.Equal(t, period, s.shortestCheckinPeriod(), "the server should check as often as the shortest period")

	time.Sleep(3 * period)
	s.updateStatus()
	s.mx.Lock()
	defer s.mx.Unlock()
	assert.Positive(t, s.components[withPeriod.ID].missedCheckins)
	assert.Zero(t, s.components[withDefault.ID].missedCheckins)
}

// As in the runtime manager, a component can have only one check-in stream at
// a time.
func TestCheckinV2OneStreamPerComponent(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 1m")})
	s.mx.Lock()
	token := s.components["synthetics-default"].token
	s.mx.Unlock()
	connect := func() (*fakeCheckinStream, <-chan error) {
		stream := newFakeCheckinStream(t)
		stream.observed <- &proto.CheckinObserved{Token: token}
		done := make(chan error, 1)
		go func() { done <- s.CheckinV2(stream) }()
		return stream, done
	}

	first, firstDone := connect()
	first.next(t)
	_, secondDone := connect()
	err = <-secondDone
	assert.Equal(t, codes.AlreadyExists, status.Code(err), "unexpected error: %v", err)

	// Once the first stream ends, the receiver can connect again.
	first.end()
	require.NoError(t, <-firstDone)
	third, _ := connect()
	third.next(t)
}

// A receiver that checks in again after missing check-ins recovers right away,
// not in the next check-in period.
func TestCheckinClearsMissedCheckins(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")
	s.Update([]component.Component{comp})
	s.mx.Lock()
	s.components[comp.ID].missedCheckins = 2
	s.mx.Unlock()

	s.checkedIn(comp.ID)
	select {
	case <-s.StatusChanged():
	default:
		require.FailNow(t, "the status should change when the receiver checks in again")
	}
	healthy := runtime.ComponentComponentState{
		Component: comp,
		State:     runtime.ComponentState{State: client.UnitStateHealthy, Message: "Healthy"},
	}
	states := []runtime.ComponentComponentState{healthy}
	s.ApplyStatus(states)
	assert.Equal(t, healthy, states[0])

	// Further check-ins don't change the status.
	s.checkedIn(comp.ID)
	select {
	case <-s.StatusChanged():
		assert.Fail(t, "a check-in that changes nothing shouldn't change the status")
	default:
	}
}

// If the server stops serving unexpectedly, it starts again in the next
// check-in period, without leaving goroutines behind.
func TestServerRestartsAfterServingFails(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	address := testAddress(t)
	s, err := New(log, address, &info.AgentInfo{}, 1024, WithCheckinPeriod(50*time.Millisecond))
	require.NoError(t, err)
	const failures = 3
	var listeners atomic.Int32
	s.createListener = func(log *logger.Logger, address string) (net.Listener, error) {
		listener, err := ipc.CreateListener(log, address)
		if listeners.Add(1) <= failures && err == nil {
			// the first listeners fail as soon as the server accepts connections
			return failingListener{listener}, nil
		}
		return listener, err
	}

	s.Start(t.Context())
	require.Eventually(t, func() bool {
		s.mx.Lock()
		defer s.mx.Unlock()
		return listeners.Load() > failures && s.serving
	}, 10*time.Second, 10*time.Millisecond, "the server should start serving again")
	require.Eventually(t, func() bool {
		conn, err := v2client.Dialer(t.Context(), address)
		if err != nil {
			return false
		}
		return conn.Close() == nil
	}, 10*time.Second, 10*time.Millisecond, "the server should accept connections again")

	// Only the goroutines of the server that is serving are left: the one
	// serving, and the one stopping it when ctx is done.
	assert.Eventually(t, func() bool {
		return serveGoroutines() == 2
	}, 10*time.Second, 10*time.Millisecond, "the goroutines of servers that stopped should end, %d are left", serveGoroutines())
}

// serveGoroutines returns how many goroutines started by serve are running.
func serveGoroutines() int {
	buf := make([]byte, 1<<20)
	for {
		n := goruntime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, stack := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(stack, "unitserver.(*Server).serve.func") {
			count++
		}
	}
	return count
}

// failingListener is a listener that fails to accept connections.
type failingListener struct{ net.Listener }

func (l failingListener) Accept() (net.Conn, error) {
	return nil, errors.New("accept failed")
}

// Streams are served by component ID, as the contract states. If a component
// is removed and added again, a stream that is still open from before gets the
// units of the new component, until the collector replaces its receiver. The
// new component has a new token, so the old receiver can't connect again.
func TestCheckinV2ReAddedComponent(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 100*1024*1024)
	require.NoError(t, err)
	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 1m")})
	s.mx.Lock()
	oldToken := s.components["synthetics-default"].token
	s.mx.Unlock()

	stream := newFakeCheckinStream(t)
	stream.observed <- &proto.CheckinObserved{Token: oldToken}
	go func() { _ = s.CheckinV2(stream) }()
	require.Len(t, stream.next(t).GetUnits(), 2)

	s.Update(nil)
	assert.Empty(t, stream.next(t).GetUnits(), "a removed component should have no units")

	s.Update([]component.Component{controlProtocolComponent("synthetics-default", "@every 5m")})
	units := stream.next(t).GetUnits()
	require.Len(t, units, 2, "the old stream should get the units of the new component")
	s.mx.Lock()
	newToken := s.components["synthetics-default"].token
	s.mx.Unlock()
	assert.NotEqual(t, oldToken, newToken, "the new component should have new credentials")

	reconnect := newFakeCheckinStream(t)
	reconnect.observed <- &proto.CheckinObserved{Token: oldToken}
	err = s.CheckinV2(reconnect)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "the old token shouldn't be valid any more: %v", err)
}

// Generating keys is slow, so the certificate authority is only created when
// it's needed: by a component with control protocol units, or by starting the
// server.
func TestAuthorityCreatedOnFirstUse(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	hasAuthority := func(s *Server) bool {
		s.mx.Lock()
		defer s.mx.Unlock()
		return s.ca != nil && s.serverCert != nil
	}

	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	assert.False(t, hasAuthority(s), "creating the server shouldn't create the authority")
	s.Register(nil)
	assert.False(t, hasAuthority(s), "registering no components shouldn't create the authority")
	s.Register([]component.Component{controlProtocolComponent("synthetics-default", "@every 1m")})
	assert.True(t, hasAuthority(s))

	started, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	started.Start(t.Context())
	assert.True(t, hasAuthority(started))
}

// fakeCheckinStream is a check-in stream that records the expected state sent to
// the receiver.
type fakeCheckinStream struct {
	grpc.ServerStream
	endOnce  sync.Once
	ctx      context.Context
	observed chan *proto.CheckinObserved
	expected chan *proto.CheckinExpected
}

func newFakeCheckinStream(t *testing.T) *fakeCheckinStream {
	stream := &fakeCheckinStream{
		ctx:      t.Context(),
		observed: make(chan *proto.CheckinObserved, 1),
		expected: make(chan *proto.CheckinExpected, 10),
	}
	t.Cleanup(stream.end)
	return stream
}

// end ends the stream from the receiver's side.
func (f *fakeCheckinStream) end() {
	f.endOnce.Do(func() { close(f.observed) })
}

// next returns the next expected state sent to the receiver.
func (f *fakeCheckinStream) next(t *testing.T) *proto.CheckinExpected {
	select {
	case msg := <-f.expected:
		return msg
	case <-time.After(10 * time.Second):
		require.FailNow(t, "timed out waiting for expected units")
		return nil
	}
}

func (f *fakeCheckinStream) Context() context.Context { return f.ctx }

func (f *fakeCheckinStream) Send(msg *proto.CheckinExpected) error {
	f.expected <- msg
	return nil
}

func (f *fakeCheckinStream) Recv() (*proto.CheckinObserved, error) {
	msg, ok := <-f.observed
	if !ok {
		return nil, io.EOF
	}
	return msg, nil
}

// Registering a component makes the connection info for its receiver
// available, without delivering any units, so the collector config can be
// built before the units are delivered.
func TestRegister(t *testing.T) {
	log, _ := loggertest.New("unitserver")
	s, err := New(log, testAddress(t), &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	comp := controlProtocolComponent("synthetics-default", "@every 1m")

	s.Register([]component.Component{comp})
	registered, err := s.ConnectionInfo(comp.ID)
	require.NoError(t, err)
	expected, _ := s.expected(comp.ID)
	assert.Empty(t, expected.GetUnits(), "registering shouldn't deliver units")

	s.Update([]component.Component{comp})
	expected, _ = s.expected(comp.ID)
	assert.Len(t, expected.GetUnits(), 2)
	updated, err := s.ConnectionInfo(comp.ID)
	require.NoError(t, err)
	assert.Equal(t, registered, updated, "the credentials should stay the same")

	// Registering doesn't remove components, and doesn't change their units.
	s.Register(nil)
	expected, _ = s.expected(comp.ID)
	assert.Len(t, expected.GetUnits(), 2)
}

// A unit that is removed and added again gets a new config state index, so a
// receiver that missed the removal still applies its new config.
func TestConfigStateIdxNeverRepeats(t *testing.T) {
	unit := func(schedule string) component.Unit {
		return controlProtocolComponent("synthetics-default", schedule).Units[0]
	}
	key := unitKey{unitType: client.UnitTypeInput, id: "monitor-a"}
	cu := &componentUnits{units: make(map[unitKey]*proto.UnitExpected)}

	require.True(t, cu.update([]component.Unit{unit("@every 1m")}))
	first := cu.units[key].ConfigStateIdx

	require.True(t, cu.update([]component.Unit{unit("@every 2m")}))
	changed := cu.units[key].ConfigStateIdx
	assert.Greater(t, changed, first, "a config change should increase the index")

	require.False(t, cu.update([]component.Unit{unit("@every 2m")}), "an unchanged config should not change the units")
	assert.Equal(t, changed, cu.units[key].ConfigStateIdx)

	require.True(t, cu.update(nil))
	require.True(t, cu.update([]component.Unit{unit("@every 3m")}))
	assert.Greater(t, cu.units[key].ConfigStateIdx, changed, "a re-added unit should get a new index")
}

// assertRejected checks that a client connecting without TLS, using the
// component ID as the token, never receives units.
func assertRejected(t *testing.T, address string, token string) {
	conn, err := grpc.NewClient("passthrough:///unitserver",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return v2client.Dialer(ctx, address) }))
	require.NoError(t, err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := proto.NewElasticAgentClient(conn).CheckinV2(ctx)
	if err == nil {
		if err = stream.Send(&proto.CheckinObserved{Token: token}); err == nil {
			_, err = stream.Recv()
		}
	}
	require.Error(t, err)
}

// drain reads the client channels, as the client blocks until they are read.
func drain(ctx context.Context, t *testing.T, agentClient client.V2) <-chan client.UnitChanged {
	changes := make(chan client.UnitChanged, 100)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case change := <-agentClient.UnitChanges():
				changes <- change
			case err := <-agentClient.Errors():
				t.Logf("client error: %v", err)
			}
		}
	}()
	return changes
}

func waitForChange(t *testing.T, changes <-chan client.UnitChanged) client.UnitChanged {
	select {
	case change := <-changes:
		return change
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for a unit change")
		return client.UnitChanged{}
	}
}
