// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package coordinator

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/elastic-agent-client/v7/pkg/client"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/cpulimit"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	pkgcomponent "github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	agentclient "github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/utils/broadcaster"
)

func TestApplyComponentState_LateStoppedFromDifferentRuntimeIgnored(t *testing.T) {
	comp1 := pkgcomponent.Component{
		ID:               "filestream-default",
		RuntimeManager:   pkgcomponent.OtelRuntimeManager,
		LastConfiguredAt: time.Now(),
	}
	comp2 := pkgcomponent.Component{
		ID:               "system/metrics-default",
		RuntimeManager:   pkgcomponent.OtelRuntimeManager,
		LastConfiguredAt: time.Now(),
	}
	coord := &Coordinator{
		state: State{
			CoordinatorState:   agentclient.Healthy,
			CoordinatorMessage: "Running",
		},
		stateBroadcaster: broadcaster.New(State{}, 0, 0),
		componentModel: []pkgcomponent.Component{
			comp1,
			comp2,
		},
	}

	filestreamID := "filestream-default"
	metricsID := "system/metrics-default"

	// Both components start under otel runtime and become healthy.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp1,
		State: runtime.ComponentState{
			State:   client.UnitStateHealthy,
			Message: "Healthy",
		},
	})
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp2,
		State: runtime.ComponentState{
			State:   client.UnitStateHealthy,
			Message: "Healthy",
		},
	})
	require.Len(t, coord.state.Components, 2)

	// simulate a delay
	// TODO: use synctest once after we upgrade to Go 1.25
	time.Sleep(100 * time.Millisecond)

	// Runtime switch: both components start under the process runtime.
	// The STARTING state is allowed to replace the existing entry even when
	// the RuntimeManager differs.
	comp1New := pkgcomponent.Component{
		ID:               "filestream-default",
		RuntimeManager:   pkgcomponent.ProcessRuntimeManager,
		LastConfiguredAt: time.Now(),
	}
	comp2New := pkgcomponent.Component{
		ID:               "system/metrics-default",
		RuntimeManager:   pkgcomponent.ProcessRuntimeManager,
		LastConfiguredAt: time.Now(),
	}

	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp1New,
		State: runtime.ComponentState{
			State:   client.UnitStateStarting,
			Message: "Starting",
		},
	})
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp2New,
		State: runtime.ComponentState{
			State:   client.UnitStateStarting,
			Message: "Starting",
		},
	})
	require.Len(t, coord.state.Components, 2, "STARTING from a new runtime should replace, not duplicate")
	for _, cs := range coord.state.Components {
		assert.Equal(t, pkgcomponent.ProcessRuntimeManager, cs.Component.RuntimeManager,
			"component %s should now be under process runtime", cs.Component.ID)
		assert.Equal(t, client.UnitStateStarting, cs.State.State)
	}

	// Process runtime components become healthy.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp1New,
		State: runtime.ComponentState{
			State:   client.UnitStateHealthy,
			Message: "Healthy: communicating with pid",
		},
	})
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp2New,
		State: runtime.ComponentState{
			State:   client.UnitStateHealthy,
			Message: "Healthy: communicating with pid",
		},
	})
	require.Len(t, coord.state.Components, 2)
	for _, cs := range coord.state.Components {
		assert.Equal(t, client.UnitStateHealthy, cs.State.State,
			"component %s should be healthy", cs.Component.ID)
	}

	// Late STOPPED events arrive from the old otel runtime. This simulates
	// the race where the otel collector takes >3 seconds to stop, so these
	// events arrive after the process runtime is already healthy.
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp1,
		State: runtime.ComponentState{
			State: client.UnitStateStopped,
		},
	})
	coord.applyComponentState(runtime.ComponentComponentState{
		Component: comp2,
		State: runtime.ComponentState{
			State: client.UnitStateStopped,
		},
	})

	// Both process runtime components must still be present and healthy.
	require.Len(t, coord.state.Components, 2,
		"late STOPPED from otel runtime must not remove process runtime components")

	componentsByID := make(map[string]runtime.ComponentComponentState, len(coord.state.Components))
	for _, cs := range coord.state.Components {
		componentsByID[cs.Component.ID] = cs
	}

	for _, id := range []string{metricsID, filestreamID} {
		cs, ok := componentsByID[id]
		require.True(t, ok, "component %s should still be present", id)
		assert.Equal(t, client.UnitStateHealthy, cs.State.State,
			"component %s should still be healthy", id)
		assert.Equal(t, pkgcomponent.ProcessRuntimeManager, cs.Component.RuntimeManager,
			"component %s should still be under process runtime", id)
	}
}

func TestApplyComponentState_StoppedFromSameRuntimeRemovesComponent(t *testing.T) {
	coord := &Coordinator{
		logger: logp.NewLogger("testing"),
		state: State{
			CoordinatorState:   agentclient.Healthy,
			CoordinatorMessage: "Running",
		},
		stateBroadcaster: broadcaster.New(State{}, 0, 0),
	}

	coord.applyComponentState(runtime.ComponentComponentState{
		Component: pkgcomponent.Component{
			ID:             "filestream-default",
			RuntimeManager: pkgcomponent.ProcessRuntimeManager,
		},
		State: runtime.ComponentState{
			State:   client.UnitStateHealthy,
			Message: "Healthy",
		},
	})
	require.Len(t, coord.state.Components, 1)

	coord.applyComponentState(runtime.ComponentComponentState{
		Component: pkgcomponent.Component{
			ID:             "filestream-default",
			RuntimeManager: pkgcomponent.ProcessRuntimeManager,
		},
		State: runtime.ComponentState{
			State: client.UnitStateStopped,
		},
	})

	assert.Empty(t, coord.state.Components,
		"STOPPED from the same runtime should remove the component")
}

func TestApplyComponentState_StartingFromNewRuntimeReplacesExisting(t *testing.T) {
	coord := &Coordinator{
		state: State{
			CoordinatorState:   agentclient.Healthy,
			CoordinatorMessage: "Running",
		},
		stateBroadcaster: broadcaster.New(State{}, 0, 0),
	}

	coord.applyComponentState(runtime.ComponentComponentState{
		Component: pkgcomponent.Component{
			ID:               "filestream-default",
			RuntimeManager:   pkgcomponent.OtelRuntimeManager,
			LastConfiguredAt: time.Now(),
		},
		State: runtime.ComponentState{
			State:   client.UnitStateHealthy,
			Message: "Healthy",
		},
	})
	require.Len(t, coord.state.Components, 1)
	assert.Equal(t, pkgcomponent.OtelRuntimeManager, coord.state.Components[0].Component.RuntimeManager)

	coord.applyComponentState(runtime.ComponentComponentState{
		Component: pkgcomponent.Component{
			ID:               "filestream-default",
			RuntimeManager:   pkgcomponent.ProcessRuntimeManager,
			LastConfiguredAt: time.Now(),
		},
		State: runtime.ComponentState{
			State:   client.UnitStateStarting,
			Message: "Starting",
		},
	})

	require.Len(t, coord.state.Components, 1,
		"STARTING from new runtime should replace, not duplicate")
	assert.Equal(t, pkgcomponent.ProcessRuntimeManager, coord.state.Components[0].Component.RuntimeManager,
		"component should now be under process runtime")
	assert.Equal(t, client.UnitStateStarting, coord.state.Components[0].State.State)
}

func TestRecoverableActionsError(t *testing.T) {
	pingErr := errors.New("fleet server ping returned a bad status code: 429")

	tt := []struct {
		id       string
		err      error
		expected agentclient.State
	}{
		{"no error", nil, agentclient.Healthy},
		{"plain error", pingErr, agentclient.Failed},
		{"recoverable error", errors.NewRecoverable(pingErr), agentclient.Degraded},
		{"wrapped recoverable error", fmt.Errorf("validating fleet client config: %w", errors.NewRecoverable(pingErr)), agentclient.Degraded},
	}

	for _, tc := range tt {
		t.Run(tc.id, func(t *testing.T) {
			coord := &Coordinator{
				state: State{
					CoordinatorState:   agentclient.Healthy,
					CoordinatorMessage: "Running",
				},
				actionsErr: tc.err,
			}

			state := coord.generateReportableState()
			assert.Equal(t, tc.expected, state.State)
			if tc.err != nil {
				var expectedMsg string
				if tc.expected == agentclient.Degraded {
					expectedMsg = "Actions degraded: " + tc.err.Error()
				} else {
					expectedMsg = "Actions failed: " + tc.err.Error()
				}
				assert.Equal(t, expectedMsg, state.Message)
			}
		})
	}
}

const (
	capNotEnforcedMessage = "CPU limit is not enforced as requested"
	removalFailedMessage  = "The CPU quota of the Agent could not be removed"
	startTimedOutMessage  = "CPU limit not enforced within 5m0s"
)

// TestCPULimitHealth checks where the CPU limit state and the start gate rank among the other health rules.
func TestCPULimitHealth(t *testing.T) {
	capOn := cpuLimitPercent(t, 50)
	degraded := &cpulimit.Snapshot{State: cpulimit.StateDegraded, Configured: capOn, Err: errors.New("quota mismatch")}
	// removalFailed is a failed removal of the agent quota after the cap was turned off.
	removalFailed := &cpulimit.Snapshot{State: cpulimit.StateDegraded, Err: errors.New("remove failed")}
	failedComponents := []runtime.ComponentComponentState{{
		Component: pkgcomponent.Component{ID: "comp-1"},
		State:     runtime.ComponentState{State: client.UnitStateFailed},
	}}
	upgrading := &coordinatorOverrideState{state: agentclient.Upgrading, message: "Upgrading"}
	badPolicy := errors.New("bad policy")
	recoverable := errors.NewRecoverable(errors.New("ping failed"))
	starting, stopped, failed := agentclient.Starting, agentclient.Stopped, agentclient.Failed

	tt := []struct {
		id       string
		cpuLimit *cpulimit.Snapshot
		// coordState is the coordinator state. It is Healthy when nil.
		coordState *agentclient.State
		override   *coordinatorOverrideState
		configErr  error
		actionsErr error
		varsErr    error
		components []runtime.ComponentComponentState
		// held and timedOut tell whether components wait for the CPU cap and whether the wait timed out.
		held     bool
		timedOut bool
		expected agentclient.State
		// message is the exact health message. messagePart is a part of a message from another health rule.
		message     string
		messagePart string
	}{
		{id: "no controller", expected: agentclient.Healthy},
		{id: "disabled", cpuLimit: &cpulimit.Snapshot{State: cpulimit.StateDisabled}, expected: agentclient.Healthy},
		{id: "unsupported", cpuLimit: &cpulimit.Snapshot{State: cpulimit.StateUnsupported, Reason: "not supported"}, expected: agentclient.Healthy},
		{id: "pending with error", cpuLimit: &cpulimit.Snapshot{State: cpulimit.StatePending, Err: errors.New("quota mismatch")}, expected: agentclient.Healthy},
		{
			id: "applied with lower effective quota",
			cpuLimit: &cpulimit.Snapshot{
				State:          cpulimit.StateApplied,
				Configured:     capOn,
				TargetQuota:    cpulimit.Quota{Kind: cpulimit.QuotaSet, CPUs: 2},
				ActiveQuota:    cpulimit.Quota{Kind: cpulimit.QuotaSet, CPUs: 2},
				EffectiveQuota: cpulimit.Quota{Kind: cpulimit.QuotaSet, CPUs: 1},
			},
			expected: agentclient.Healthy,
		},
		{id: "removal failed", cpuLimit: removalFailed, expected: agentclient.Degraded, message: removalFailedMessage},
		{id: "degraded", cpuLimit: degraded, expected: agentclient.Degraded, message: capNotEnforcedMessage},
		{id: "degraded with invalid policy", cpuLimit: degraded, configErr: badPolicy, expected: agentclient.Failed, messagePart: "Invalid policy"},
		{id: "degraded with failed component", cpuLimit: degraded, components: failedComponents, expected: agentclient.Degraded, messagePart: "components/units"},
		{id: "degraded with override state", cpuLimit: degraded, override: upgrading, expected: agentclient.Upgrading},
		{id: "degraded with starting coordinator", cpuLimit: degraded, coordState: &starting, expected: agentclient.Starting},
		{id: "degraded with stopped coordinator", cpuLimit: degraded, coordState: &stopped, expected: agentclient.Stopped},
		{id: "degraded with failed coordinator", cpuLimit: degraded, coordState: &failed, expected: agentclient.Failed},
		{id: "held", held: true, expected: agentclient.Starting, message: gateWaitingMessage},
		{id: "held with invalid policy", held: true, configErr: badPolicy, expected: agentclient.Failed, messagePart: "Invalid policy"},
		{id: "held with failed component", held: true, components: failedComponents, expected: agentclient.Degraded, messagePart: "components/units"},
		{id: "held with degraded CPU limit", held: true, cpuLimit: degraded, expected: agentclient.Degraded, message: capNotEnforcedMessage},
		{id: "held with override state", held: true, override: upgrading, expected: agentclient.Upgrading},
		{id: "held with stopped coordinator", held: true, coordState: &stopped, expected: agentclient.Stopped},
		{id: "held with recoverable actions error", held: true, actionsErr: recoverable, expected: agentclient.Degraded, messagePart: "Actions degraded"},
		{id: "held after the timeout", held: true, timedOut: true, expected: agentclient.Failed, message: startTimedOutMessage},
		{id: "held after the timeout with failed component", held: true, timedOut: true, components: failedComponents, expected: agentclient.Failed, message: startTimedOutMessage},
		{id: "held after the timeout with invalid policy", held: true, timedOut: true, configErr: badPolicy, expected: agentclient.Failed, messagePart: "Invalid policy"},
		{id: "held after the timeout with recoverable actions error", held: true, timedOut: true, actionsErr: recoverable, expected: agentclient.Failed, message: startTimedOutMessage},
		{id: "held after the timeout with vars manager error", held: true, timedOut: true, varsErr: errors.New("observe failed"), expected: agentclient.Failed, messagePart: "Vars manager"},
		{id: "held after the timeout with actions error", held: true, timedOut: true, actionsErr: errors.New("ack failed"), expected: agentclient.Failed, messagePart: "Actions failed"},
		{id: "held after the timeout with stopped coordinator", held: true, timedOut: true, coordState: &stopped, expected: agentclient.Stopped},
		{id: "held with starting coordinator", held: true, coordState: &starting, expected: agentclient.Starting},
		{id: "held after the timeout with starting coordinator", held: true, timedOut: true, coordState: &starting, expected: agentclient.Failed, message: startTimedOutMessage},
		{id: "held after the timeout with starting coordinator and recoverable actions error", held: true, timedOut: true, coordState: &starting, actionsErr: recoverable, expected: agentclient.Failed, message: startTimedOutMessage},
		{id: "held after the timeout with starting coordinator and override state", held: true, timedOut: true, coordState: &starting, override: upgrading, expected: agentclient.Upgrading},
	}

	for _, tc := range tt {
		t.Run(tc.id, func(t *testing.T) {
			coordState := agentclient.Healthy
			if tc.coordState != nil {
				coordState = *tc.coordState
			}
			coord := &Coordinator{
				state: State{
					CoordinatorState: coordState,
					Components:       tc.components,
					CPULimit:         tc.cpuLimit,
				},
				overrideState: tc.override,
				configErr:     tc.configErr,
				actionsErr:    tc.actionsErr,
				varsMgrErr:    tc.varsErr,
				startGate:     startGate{held: tc.held, timedOut: tc.timedOut},
			}

			state := coord.generateReportableState()
			assert.Equal(t, tc.expected, state.State)
			if tc.message != "" {
				assert.Equal(t, tc.message, state.Message)
			}
			assert.Contains(t, state.Message, tc.messagePart)
		})
	}
}

// TestSetCPULimitStateRefresh checks that a new CPU limit state is stored and asks for a refresh only when it changed.
func TestSetCPULimitStateRefresh(t *testing.T) {
	applied := cpulimit.Snapshot{State: cpulimit.StateApplied, Configured: cpuLimitPercent(t, 50), Err: fmt.Errorf("old")}
	sameApplied := cpulimit.Snapshot{State: cpulimit.StateApplied, Configured: cpuLimitPercent(t, 50), Err: fmt.Errorf("old")}
	degraded := cpulimit.Snapshot{State: cpulimit.StateDegraded, Configured: cpuLimitPercent(t, 50), Err: fmt.Errorf("new")}
	lowerEffective := applied
	lowerEffective.EffectiveQuota = cpulimit.Quota{Kind: cpulimit.QuotaSet, CPUs: 1}

	tt := []struct {
		id      string
		old     *cpulimit.Snapshot
		next    cpulimit.Snapshot
		refresh bool
	}{
		{id: "nothing changed", old: &applied, next: sameApplied, refresh: false},
		{id: "state changed", old: &applied, next: degraded, refresh: true},
		{id: "only the effective quota changed", old: &applied, next: lowerEffective, refresh: true},
		{id: "first state", old: nil, next: degraded, refresh: true},
	}

	for _, tc := range tt {
		t.Run(tc.id, func(t *testing.T) {
			coord := &Coordinator{state: State{CPULimit: tc.old}}

			coord.setCPULimitState(tc.next)
			assert.Equal(t, tc.refresh, coord.stateNeedsRefresh)
			require.NotNil(t, coord.state.CPULimit)
			assert.Equal(t, tc.next, *coord.state.CPULimit)
		})
	}
}

// TestReportedCPULimitStateIsACopy checks that a change to the reported CPU limit state does not reach the coordinator.
func TestReportedCPULimitStateIsACopy(t *testing.T) {
	coord := &Coordinator{}
	coord.setCPULimitState(cpulimit.Snapshot{State: cpulimit.StateApplied})

	reported := coord.generateReportableState()
	require.NotNil(t, reported.CPULimit)
	reported.CPULimit.State = cpulimit.StateDegraded
	assert.Equal(t, cpulimit.StateApplied, coord.state.CPULimit.State)
}
