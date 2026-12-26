// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package application

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/ttl"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage/store"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker/retrier"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/client"
	"github.com/elastic/elastic-agent/internal/pkg/hostinfo"
	"github.com/elastic/elastic-agent/internal/pkg/remote"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type mockDispatcher struct {
	mock.Mock
}

func (m *mockDispatcher) Dispatch(ctx context.Context, detailsSetter details.Observer, ack acker.Acker, actions ...fleetapi.Action) {
	m.Called(ctx, detailsSetter, ack, actions)
}

func (m *mockDispatcher) Errors() <-chan error {
	args := m.Called()
	return args.Get(0).(<-chan error)
}

type mockGateway struct {
	mock.Mock
}

func (m *mockGateway) Run(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}

func (m *mockGateway) Errors() <-chan error {
	args := m.Called()
	return args.Get(0).(<-chan error)
}

func (m *mockGateway) Actions() <-chan []fleetapi.Action {
	args := m.Called()
	return args.Get(0).(<-chan []fleetapi.Action)
}

func (m *mockGateway) SetClient(c client.Sender) {
	m.Called(c)
}

type mockAcker struct {
	mock.Mock
}

func (m *mockAcker) Ack(ctx context.Context, action fleetapi.Action) error {
	args := m.Called(ctx, action)
	return args.Error(0)
}

func (m *mockAcker) Commit(ctx context.Context) error {
	args := m.Called(ctx)
	return args.Error(0)
}

func Test_runDispatcher(t *testing.T) {
	tests := []struct {
		name                string
		mockGateway         func(chan []fleetapi.Action) *mockGateway
		mockDispatcher      func() *mockDispatcher
		flushInterval       time.Duration
		contextTimeout      time.Duration
		skipOnWindowsReason string
	}{{
		name: "dispatcher not called",
		mockGateway: func(ch chan []fleetapi.Action) *mockGateway {
			gateway := &mockGateway{}
			gateway.On("Actions").Return((<-chan []fleetapi.Action)(ch))
			return gateway
		},
		mockDispatcher: func() *mockDispatcher {
			dispatcher := &mockDispatcher{}
			return dispatcher
		},
		flushInterval:  time.Second,
		contextTimeout: time.Millisecond * 100,
	}, {
		name: "gateway actions passed",
		mockGateway: func(ch chan []fleetapi.Action) *mockGateway {
			ch <- []fleetapi.Action{&fleetapi.ActionUnknown{ActionID: "test"}}
			gateway := &mockGateway{}
			gateway.On("Actions").Return((<-chan []fleetapi.Action)(ch))
			return gateway
		},
		mockDispatcher: func() *mockDispatcher {
			dispatcher := &mockDispatcher{}
			dispatcher.On("Dispatch", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Once()
			return dispatcher
		},
		flushInterval:  time.Second,
		contextTimeout: time.Millisecond * 200,
	}, {
		name: "no gateway actions, dispatcher is flushed",
		mockGateway: func(ch chan []fleetapi.Action) *mockGateway {
			gateway := &mockGateway{}
			gateway.On("Actions").Return((<-chan []fleetapi.Action)(ch))
			return gateway
		},
		mockDispatcher: func() *mockDispatcher {
			dispatcher := &mockDispatcher{}
			dispatcher.On("Dispatch", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Once()
			dispatcher.On("Dispatch", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Maybe() // allow a second call in case there are timing issues in the CI pipeline
			return dispatcher
		},
		flushInterval:  time.Millisecond * 60,
		contextTimeout: time.Millisecond * 100,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && tc.skipOnWindowsReason != "" {
				t.Skip(tc.skipOnWindowsReason)
			}

			ch := make(chan []fleetapi.Action, 1)
			gateway := tc.mockGateway(ch)
			dispatcher := tc.mockDispatcher()
			detailsSetter := func(upgradeDetails *details.Details) {}
			acker := &mockAcker{}

			ctx, cancel := context.WithTimeout(context.Background(), tc.contextTimeout)
			defer cancel()
			runDispatcher(ctx, dispatcher, gateway, detailsSetter, acker, tc.flushInterval)
			assert.Empty(t, ch)

			gateway.AssertExpectations(t)
			dispatcher.AssertExpectations(t)
			acker.AssertExpectations(t)
		})
	}
}

type fakeClientSetter struct {
	clientCh chan client.Sender
}

func (f *fakeClientSetter) SetClient(c client.Sender) {
	f.clientCh <- c
}

type fakeUpgradeManager struct {
	coordinator.UpgradeManager
	acked bool
}

func (f *fakeUpgradeManager) Ack(_ context.Context, _ acker.Acker) error {
	f.acked = true
	return nil
}

func (f *fakeUpgradeManager) MarkerWatcher() upgrade.MarkerWatcher {
	return nil
}

func newTestManagedConfigManager(t *testing.T, agentInfo *info.MockAgent, ss *store.StateStore) (*managedConfigManager, *fakeClientSetter, *fakeUpgradeManager) {
	t.Helper()
	agentInfo.EXPECT().GetTags().Return(nil)
	log, _ := loggertest.New("managed")

	rollbacksSource := ttl.NewMockReadOnlySource(t)
	rollbacksSource.EXPECT().GetAll().Return(nil, nil, nil).Maybe()

	fleetClient, err := remote.NewWithConfig(log, remote.DefaultClientConfig(), nil)
	require.NoError(t, err)

	cfg := configuration.DefaultConfiguration()
	setter := &fakeClientSetter{clientCh: make(chan client.Sender, 1)}
	upgradeMgr := &fakeUpgradeManager{}
	m, err := newManagedConfigManager(log, agentInfo, nil, cfg, nil, nil, 0, "", fleetClient, nil, nil, retrier.New(nil, log), ss, nil, rollbacksSource, hostinfo.FetchFunc(func(context.Context) (hostinfo.Info, error) {
		return hostinfo.Info{Hostname: "Test-Host"}, nil
	}), setter)
	require.NoError(t, err)
	m.coord = coordinator.New(log, cfg, logger.DefaultLogLevel, agentInfo, component.RuntimeSpecs{}, nil, upgradeMgr, nil, nil, nil, nil, nil, true, nil, nil, nil, nil)
	return m, setter, upgradeMgr
}

func TestManagedConfigManager_Run(t *testing.T) {
	m, _, _ := newTestManagedConfigManager(t, info.NewMockAgent(t), newTestStateStore(t))
	m.coord = nil
	require.ErrorContains(t, m.Run(t.Context()), "coord must be set", "Run should require a coordinator")

	// Note: a previously-unenrolled agent no longer returns early from Run; it
	// keeps Fleet communication open so it can still receive a follow-up UNINSTALL
	// (see TestManagedConfigManager_wasUnenrolled and the uninstall integration
	// test). The old "returns early when previously unenrolled" case is therefore
	// obsolete and removed here.

	reloadErr := errors.New("reload failed")
	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().ReloadID(mock.Anything).Return(reloadErr)
	m, setter, _ := newTestManagedConfigManager(t, agentInfo, newTestStateStore(t))
	require.ErrorIs(t, m.Run(t.Context()), reloadErr, "Run should return the error from reloading the agent ID")
	assert.Empty(t, setter.clientCh, "Run should not set the client when reloading the agent ID fails")

	agentInfo = info.NewMockAgent(t)
	agentInfo.EXPECT().ReloadID(mock.Anything).Return(nil)
	agentInfo.EXPECT().AgentID().Return("agent-id")
	m, setter, upgradeMgr := newTestManagedConfigManager(t, agentInfo, newTestStateStore(t))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runErr := make(chan error, 1)
	go func() {
		runErr <- m.Run(ctx)
	}()

	select {
	case c := <-setter.clientCh:
		assert.Same(t, m.client, c)
	case <-time.After(10 * time.Second):
		t.Fatal("SetClient was not called on the initial client setter")
	}
	assert.True(t, upgradeMgr.acked, "pending upgrade should be acked on startup")

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
}

type fakeRestartAcker struct {
	errs  []error
	calls int
}

func (f *fakeRestartAcker) Ack(_ context.Context, _ fleetapi.Action) error {
	var err error
	if f.calls < len(f.errs) {
		err = f.errs[f.calls]
	}
	f.calls++
	return err
}

func newTestStateStore(t *testing.T) *store.StateStore {
	t.Helper()
	log, _ := loggertest.New("state_store")
	s, err := storage.NewDiskStore(filepath.Join(t.TempDir(), "state.json"))
	require.NoError(t, err)
	ss, err := store.NewStateStore(log, s)
	require.NoError(t, err)
	return ss
}

func restartAction(id string, expiration time.Time) *fleetapi.ActionRestart {
	a := &fleetapi.ActionRestart{ActionID: id, ActionType: fleetapi.ActionTypeRestart}
	if !expiration.IsZero() {
		a.ActionExpiration = expiration.UTC().Format(time.RFC3339)
	}
	return a
}

func TestManagedConfigManager_restartActionExpired(t *testing.T) {
	m := &managedConfigManager{}
	now := time.Now()

	assert.True(t, m.restartActionExpired(restartAction("a", now.Add(-time.Minute)), now),
		"past expiration should be expired")
	assert.False(t, m.restartActionExpired(restartAction("a", now.Add(time.Minute)), now),
		"future expiration should not be expired")
	assert.False(t, m.restartActionExpired(restartAction("a", time.Time{}), now),
		"missing expiration should never expire")
	assert.False(t, m.restartActionExpired(&fleetapi.ActionPolicyChange{}, now),
		"non-scheduled action should never be reported expired")
	assert.True(t, m.restartActionExpired(
		&fleetapi.ActionRestart{ActionID: "a", ActionType: fleetapi.ActionTypeRestart, ActionExpiration: "not-a-timestamp"}, now),
		"malformed expiration should be treated as expired so it is discarded")
}

func TestManagedConfigManager_wasUnenrolled(t *testing.T) {
	log, _ := loggertest.New("managed")

	t.Run("no persisted action", func(t *testing.T) {
		m := &managedConfigManager{log: log, stateStore: newTestStateStore(t)}
		assert.False(t, m.wasUnenrolled())
	})

	t.Run("persisted UNENROLL marks the agent as awaiting uninstall", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		require.NoError(t, ss.Save())
		m := &managedConfigManager{log: log, stateStore: ss}
		// A persisted UNENROLL means the agent was unenrolled as the first step of
		// a remote uninstall; Run keeps Fleet communication open (rather than
		// returning early) so a follow-up UNINSTALL/CANCEL can still be received,
		// while this same condition prevents the old policy from being restored.
		assert.True(t, m.wasUnenrolled())
	})

	t.Run("persisted non-unenroll action", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetAction(&fleetapi.ActionUpgrade{ActionID: "p1", ActionType: fleetapi.ActionTypeUpgrade})
		require.NoError(t, ss.Save())
		m := &managedConfigManager{log: log, stateStore: ss}
		assert.False(t, m.wasUnenrolled())
	})
}

func TestManagedConfigManager_uninstallContextHelpers(t *testing.T) {
	log, _ := loggertest.New("managed")

	// While the agent is awaiting a remote uninstall, both helpers must use the
	// values captured at unenroll time rather than the live ones, because the empty
	// unenroll policy has reset the live protection key and eligibility.
	t.Run("uses the retained context while awaiting uninstall", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		ss.SetUninstallContext([]byte("captured-key"), false)
		require.NoError(t, ss.Save())

		m := &managedConfigManager{log: log, stateStore: ss}

		assert.Equal(t, []byte("captured-key"), m.uninstallSignatureValidationKey(),
			"must verify with the signing key captured at unenroll time")
		assert.False(t, m.remoteUninstallEnabled(),
			"must gate on the eligibility captured at unenroll time")
	})
}

func TestManagedConfigManager_actionSignatureValidationKey(t *testing.T) {
	log, _ := loggertest.New("managed")

	// The coordinator fixture has no live protection key, as after the empty
	// unenroll policy reset it.
	t.Run("fresh agent uses the live key", func(t *testing.T) {
		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, stateStore: newTestStateStore(t)}
		assert.Nil(t, m.actionSignatureValidationKey())
	})

	t.Run("after a revert and before a policy is applied the retained key is used", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetUninstallContext([]byte("captured-key"), true)
		require.NoError(t, ss.Save())
		agentInfo := info.NewMockAgent(t)
		agentInfo.EXPECT().Unprivileged().Return(false).Maybe()
		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, agentInfo: agentInfo, stateStore: ss}

		assert.Equal(t, []byte("captured-key"), m.actionSignatureValidationKey(),
			"an empty live key would skip verification of RESTART and MIGRATE")
		assert.Equal(t, []byte("captured-key"), m.uninstallSignatureValidationKey())
		key, _ := m.captureUninstallContext()
		assert.Equal(t, []byte("captured-key"), key,
			"an UNENROLL before the re-sent policy is applied must capture the retained key, not the empty live one")
	})

	t.Run("a saved policy the coordinator has not applied keeps the retained key", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetUninstallContext([]byte("captured-key"), true)
		require.NoError(t, ss.SaveAction(&fleetapi.ActionPolicyChange{ActionID: "p1", ActionType: fleetapi.ActionTypePolicyChange}))
		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, stateStore: ss}

		assert.Equal(t, []byte("captured-key"), m.actionSignatureValidationKey(),
			"the policy handler saves the policy before the coordinator installs its protection configuration")
	})

	t.Run("after the coordinator applies a policy the live key is used", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetUninstallContext([]byte("captured-key"), true)
		require.NoError(t, ss.SaveAction(&fleetapi.ActionPolicyChange{ActionID: "p1", ActionType: fleetapi.ActionTypePolicyChange}))
		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, stateStore: ss}
		m.appliedPolicies.Add(1)

		assert.Nil(t, m.actionSignatureValidationKey(),
			"the applied policy's protection key, empty here, must be used once it is applied")
	})

	t.Run("a policy applied before the revert does not end the fallback", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetUninstallContext([]byte("captured-key"), true)
		require.NoError(t, ss.Save())
		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, stateStore: ss}
		m.appliedPolicies.Add(1)
		m.appliedPoliciesAtRevert.Store(m.appliedPolicies.Load())

		assert.Equal(t, []byte("captured-key"), m.actionSignatureValidationKey())
		m.appliedPolicies.Add(1)
		assert.Nil(t, m.actionSignatureValidationKey(), "a policy applied after the revert ends the fallback")
	})
}

func TestManagedConfigManager_captureUninstallContext(t *testing.T) {
	log, _ := loggertest.New("managed")

	t.Run("first unenroll captures the live context", func(t *testing.T) {
		// Not yet awaiting uninstall: the helpers return the live values, which the
		// handler then persists before the empty policy resets them. Unit tests do
		// not run installed/supervised, so the live eligibility is false.
		agentInfo := info.NewMockAgent(t)
		agentInfo.EXPECT().Unprivileged().Return(false).Maybe()

		ss := newTestStateStore(t)
		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, agentInfo: agentInfo, stateStore: ss}

		key, eligible := m.captureUninstallContext()
		assert.Nil(t, key, "a fresh agent has no live signing key in this fixture")
		assert.False(t, eligible,
			"the live eligibility is captured on the first unenroll (not installed/supervised in tests)")
	})

	t.Run("redelivered unenroll preserves the retained context", func(t *testing.T) {
		// Already awaiting uninstall (the empty policy reset the live key to empty).
		// A replayed UNENROLL must capture the originally retained key and eligibility,
		// not overwrite them with the now-reset live values, otherwise an unsigned
		// UNINSTALL would later pass verification.
		ss := newTestStateStore(t)
		ss.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		ss.SetUninstallContext([]byte("captured-key"), true)
		require.NoError(t, ss.Save())

		m := &managedConfigManager{log: log, coord: &coordinator.Coordinator{}, stateStore: ss}

		key, eligible := m.captureUninstallContext()
		assert.Equal(t, []byte("captured-key"), key,
			"a redelivered UNENROLL must preserve the originally captured signing key")
		assert.True(t, eligible,
			"a redelivered UNENROLL must preserve the originally captured eligibility")
	})
}

func TestManagedConfigManager_eligibleForRemoteUninstall(t *testing.T) {
	log, _ := loggertest.New("managed")

	t.Run("ineligible while awaiting is not eligible", func(t *testing.T) {
		// The eligibility captured at unenroll time is false, so the agent is not
		// awaiting a remote uninstall.
		ss := newTestStateStore(t)
		ss.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		ss.SetUninstallContext(nil, false)
		require.NoError(t, ss.Save())

		m := &managedConfigManager{log: log, stateStore: ss}

		assert.False(t, m.eligibleForRemoteUninstall(),
			"an agent that advertised uninstallable=false must not be eligible")
	})

	t.Run("awaiting without a captured context is not eligible", func(t *testing.T) {
		// An agent unenrolled without a captured uninstall context (e.g. by an older
		// version) was unenrolled through the legacy path that invalidated its
		// credentials. It must not fall back to the default-on live flag and reopen
		// the gateway.
		ss := newTestStateStore(t)
		ss.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		require.NoError(t, ss.Save())

		m := &managedConfigManager{log: log, stateStore: ss}

		assert.False(t, m.remoteUninstallEnabled(),
			"an unenrolled agent without a captured context must not be treated as remote-uninstall enabled")
		assert.False(t, m.eligibleForRemoteUninstall(),
			"an unenrolled agent without a captured context must not be eligible")
	})
}

func TestManagedConfigManager_Run_ineligibleUnenrolledStaysIdle(t *testing.T) {
	// An unenrolled agent that is not eligible for a remote uninstall must return
	// early (stay idle) instead of keeping Fleet communication open: Fleet performed
	// a legacy unenroll that invalidated its credentials, so check-ins would only
	// fail, and returning early also avoids resurrecting components removed by the
	// unenroll. Unit tests do not run installed/supervised, so the agent is not
	// eligible here.
	log, _ := loggertest.New("managed")

	agentInfo := info.NewMockAgent(t)
	agentInfo.EXPECT().Unprivileged().Return(false).Maybe()

	ss := newTestStateStore(t)
	ss.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
	require.NoError(t, ss.Save())

	m := &managedConfigManager{
		log:        log,
		coord:      &coordinator.Coordinator{},
		agentInfo:  agentInfo,
		stateStore: ss,
		cfg: &configuration.Configuration{
			Fleet: &configuration.FleetAgentConfig{},
		},
	}

	// Run must return promptly without error (the early return fires before any
	// dispatcher/gateway/Fleet-Server setup).
	require.NoError(t, m.Run(t.Context()),
		"Run must return early for an unenrolled agent not eligible for remote uninstall")
}

func TestManagedConfigManager_ackPendingRestart(t *testing.T) {
	log, _ := loggertest.New("managed")

	t.Run("no pending action is a no-op", func(t *testing.T) {
		ss := newTestStateStore(t)
		ack := &fakeRestartAcker{}
		m := &managedConfigManager{log: log, stateStore: ss, restartAcker: ack}

		m.ackPendingRestart(t.Context())
		assert.Equal(t, 0, ack.calls, "should not ack when there is nothing pending")
	})

	t.Run("expired pending action is discarded without acking", func(t *testing.T) {
		ss := newTestStateStore(t)
		ss.SetPendingAckAction(restartAction("expired", time.Now().Add(-time.Hour)))
		require.NoError(t, ss.Save())

		ack := &fakeRestartAcker{}
		m := &managedConfigManager{log: log, stateStore: ss, restartAcker: ack}

		m.ackPendingRestart(t.Context())
		assert.Equal(t, 0, ack.calls, "expired action must not be acked")
		assert.Nil(t, ss.PendingAckAction(), "expired action must be cleared")
	})
}

func TestManagedConfigManager_retryAckPendingRestart(t *testing.T) {
	log, _ := loggertest.New("managed")

	t.Run("successful ack clears the persisted action", func(t *testing.T) {
		ss := newTestStateStore(t)
		action := restartAction("ok", time.Time{})
		ss.SetPendingAckAction(action)
		require.NoError(t, ss.Save())

		ack := &fakeRestartAcker{errs: []error{nil}}
		m := &managedConfigManager{log: log, stateStore: ss, restartAcker: ack}

		m.retryAckPendingRestart(t.Context(), action)
		assert.Equal(t, 1, ack.calls)
		assert.Nil(t, ss.PendingAckAction(), "acked action must be cleared")
	})

	t.Run("failed ack retains the persisted action when context is cancelled", func(t *testing.T) {
		ss := newTestStateStore(t)
		action := restartAction("retry", time.Time{})
		ss.SetPendingAckAction(action)
		require.NoError(t, ss.Save())

		ack := &fakeRestartAcker{errs: []error{errors.New("fleet unreachable")}}
		m := &managedConfigManager{log: log, stateStore: ss, restartAcker: ack}

		// Cancelled context makes the backoff return immediately after the first failure.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		m.retryAckPendingRestart(ctx, action)
		assert.Equal(t, 1, ack.calls)
		require.NotNil(t, ss.PendingAckAction(), "unacked action must be retained for the next startup")
		assert.Equal(t, action, ss.PendingAckAction())
	})

	t.Run("action that expires mid-retry is discarded", func(t *testing.T) {
		ss := newTestStateStore(t)
		action := restartAction("expiring", time.Now().Add(-time.Second))
		ss.SetPendingAckAction(action)
		require.NoError(t, ss.Save())

		ack := &fakeRestartAcker{errs: []error{errors.New("fleet unreachable")}}
		m := &managedConfigManager{log: log, stateStore: ss, restartAcker: ack}

		m.retryAckPendingRestart(t.Context(), action)
		assert.Equal(t, 1, ack.calls)
		assert.Nil(t, ss.PendingAckAction(), "expired action must be cleared")
	})
}
