// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	api "github.com/elastic/fleet-server/pkg/api"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/actions/handlers"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker/noop"
	"github.com/elastic/elastic-agent/internal/pkg/queue"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
)

// recordingAcker records acked actions and commit calls for assertions.
type recordingAcker struct {
	acked     []fleetapi.Action
	committed int
}

func (a *recordingAcker) Ack(_ context.Context, action fleetapi.Action) error {
	a.acked = append(a.acked, action)
	return nil
}

func (a *recordingAcker) Commit(_ context.Context) error {
	a.committed++
	return nil
}

func TestGateUninstallActions(t *testing.T) {
	log, _ := loggertest.New("TestGateUninstallActions")
	ctx := context.Background()

	ids := func(actions []fleetapi.Action) []string {
		out := make([]string, len(actions))
		for i, a := range actions {
			out[i] = a.ID()
		}
		return out
	}

	t.Run("rejects UNINSTALL when the agent has not been unenrolled", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		d.SetWasUnenrolled(func() bool { return false })

		uninstall := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		upgrade := &fleetapi.ActionUpgrade{ActionID: "up1", ActionType: fleetapi.ActionTypeUpgrade}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{uninstall, upgrade}, acker)

		assert.Equal(t, []string{"up1"}, ids(kept), "non-uninstall actions pass through when not unenrolled")
		assert.Equal(t, []string{"u1"}, ids(acker.acked), "the rejected UNINSTALL is acked")
		assert.ErrorIs(t, uninstall.Err, errUninstallRequiresUnenroll, "the rejection reason is recorded on the action")
		assert.Equal(t, 1, acker.committed, "rejection acks are flushed")
	})

	t.Run("while awaiting uninstall only UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS/UNENROLL/REVERT_UNENROLL are allowed", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		d.SetWasUnenrolled(func() bool { return true })

		upgrade := &fleetapi.ActionUpgrade{ActionID: "up1", ActionType: fleetapi.ActionTypeUpgrade}
		uninstall := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		cancel := &fleetapi.ActionCancel{ActionID: "c1", ActionType: fleetapi.ActionTypeCancel}
		diag := &fleetapi.ActionDiagnostics{ActionID: "d1", ActionType: fleetapi.ActionTypeDiagnostics}
		// A redelivered UNENROLL is allowed through so the handler can re-run and
		// finish an unenroll interrupted by a crash (Fleet keeps resending it until
		// it is acked; re-running is idempotent).
		unenroll := &fleetapi.ActionUnenroll{ActionID: "ue1", ActionType: fleetapi.ActionTypeUnenroll}
		// REVERT_UNENROLL is allowed through: it returns the agent to normal
		// operation.
		revert := &fleetapi.ActionRevertUnenroll{ActionID: "re1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		// POLICY_CHANGE, SETTINGS and POLICY_REASSIGN are rejected while awaiting
		// uninstall and must record the error so Fleet does not treat them as
		// successfully applied.
		policy := &fleetapi.ActionPolicyChange{ActionID: "p1", ActionType: fleetapi.ActionTypePolicyChange}
		settings := &fleetapi.ActionSettings{ActionID: "s1", ActionType: fleetapi.ActionTypeSettings}
		reassign := &fleetapi.ActionPolicyReassign{ActionID: "pr1", ActionType: fleetapi.ActionTypePolicyReassign}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{upgrade, uninstall, cancel, diag, unenroll, revert, policy, settings, reassign}, acker)

		assert.Equal(t, []string{"u1", "c1", "d1", "ue1", "re1"}, ids(kept), "allowed actions pass through")
		assert.Equal(t, []string{"up1", "p1", "s1", "pr1"}, ids(acker.acked), "the disallowed actions are rejected and acked")
		assert.ErrorIs(t, upgrade.Err, errActionWhileAwaitingUninstall)
		assert.ErrorIs(t, policy.Err, errActionWhileAwaitingUninstall,
			"a rejected POLICY_CHANGE must record the error so Fleet does not treat it as applied")
		assert.ErrorIs(t, settings.Err, errActionWhileAwaitingUninstall,
			"a rejected SETTINGS must record the error so Fleet does not treat it as applied")
		assert.ErrorIs(t, reassign.Err, errActionWhileAwaitingUninstall,
			"a rejected POLICY_REASSIGN must record the error so Fleet does not treat it as applied")
		assert.Equal(t, 1, acker.committed)
	})

	t.Run("a rejected input action records the error so it is not acked as a success", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		d.SetWasUnenrolled(func() bool { return true })

		// Input actions (e.g. osquery, response actions) carry their error as a
		// string rather than an error field; the rejection must still be recorded
		// so the ack reports a failure instead of a silent success.
		app := &fleetapi.ActionApp{ActionID: "a1", ActionType: fleetapi.ActionTypeInputAction, InputType: "osquery"}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{app}, acker)

		assert.Empty(t, ids(kept), "the input action is rejected while awaiting uninstall")
		assert.Equal(t, []string{"a1"}, ids(acker.acked), "the rejected input action is acked")
		assert.Equal(t, errActionWhileAwaitingUninstall.Error(), app.Error,
			"the rejection error must be recorded so the ack is a failure, not a silent success")
	})

	t.Run("no rejection when nothing is disallowed", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		d.SetWasUnenrolled(func() bool { return false })

		upgrade := &fleetapi.ActionUpgrade{ActionID: "up1", ActionType: fleetapi.ActionTypeUpgrade}
		cancel := &fleetapi.ActionCancel{ActionID: "c1", ActionType: fleetapi.ActionTypeCancel}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{upgrade, cancel}, acker)

		assert.Equal(t, []string{"up1", "c1"}, ids(kept))
		assert.Empty(t, acker.acked, "nothing is rejected")
		assert.Equal(t, 0, acker.committed, "no commit when there were no rejections")
	})

	t.Run("no gate when wasUnenrolled is unset", func(t *testing.T) {
		d := &ActionDispatcher{log: log}

		uninstall := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{uninstall}, acker)

		assert.Equal(t, []string{"u1"}, ids(kept), "without the predicate the dispatcher does not gate")
		assert.Empty(t, acker.acked)
	})

	t.Run("rejects UNINSTALL when the remote uninstall capability is disabled", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		// Even an unenrolled agent awaiting uninstall must reject the UNINSTALL when
		// the capability is disabled for it.
		d.SetWasUnenrolled(func() bool { return true })
		d.SetRemoteUninstallEnabled(func() bool { return false })

		uninstall := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		diag := &fleetapi.ActionDiagnostics{ActionID: "d1", ActionType: fleetapi.ActionTypeDiagnostics}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{uninstall, diag}, acker)

		assert.Equal(t, []string{"d1"}, ids(kept), "non-uninstall actions still pass through")
		assert.Equal(t, []string{"u1"}, ids(acker.acked), "the UNINSTALL is rejected and acked")
		assert.ErrorIs(t, uninstall.Err, errUninstallDisabled, "the rejection reason is recorded on the action")
		assert.Equal(t, 1, acker.committed, "rejection acks are flushed")
	})

	t.Run("allows UNINSTALL when the remote uninstall capability is enabled", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		d.SetWasUnenrolled(func() bool { return true })
		d.SetRemoteUninstallEnabled(func() bool { return true })

		uninstall := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{uninstall}, acker)

		assert.Equal(t, []string{"u1"}, ids(kept), "the UNINSTALL passes through when the capability is enabled")
		assert.Empty(t, acker.acked, "nothing is rejected")
	})
}

type mockHandler struct {
	mock.Mock
}

func (h *mockHandler) Handle(ctx context.Context, a fleetapi.Action, acker acker.Acker) error {
	args := h.Called(ctx, a, acker)
	return args.Error(0)
}

// need various action structs as the dispather uses type reflection for routing, not action.Type()
type mockAction struct {
	mock.Mock
}
type mockOtherAction struct {
	mockAction
}
type mockScheduledAction struct {
	mockAction
}
type mockRetryableAction struct {
	mockScheduledAction
}

func (m *mockAction) ID() string {
	args := m.Called()
	return args.String(0)
}
func (m *mockAction) Type() string {
	args := m.Called()
	return args.String(0)
}
func (m *mockAction) String() string {
	args := m.Called()
	return args.String(0)
}
func (m *mockAction) AckEvent(agentID string, ts time.Time) api.AckRequest_Events_Item {
	args := m.Called(agentID, ts)
	return args.Get(0).(api.AckRequest_Events_Item)
}
func (m *mockScheduledAction) StartTime() (time.Time, error) {
	args := m.Called()
	return args.Get(0).(time.Time), args.Error(1)
}
func (m *mockScheduledAction) Expiration() (time.Time, error) {
	args := m.Called()
	return args.Get(0).(time.Time), args.Error(1)
}
func (m *mockRetryableAction) RetryAttempt() int {
	args := m.Called()
	return args.Int(0)
}
func (m *mockRetryableAction) SetRetryAttempt(n int) {
	m.Called(n)
}
func (m *mockRetryableAction) SetStartTime(ts time.Time) {
	m.Called(ts)
}
func (m *mockRetryableAction) GetError() error {
	args := m.Called()
	return args.Error(0)
}
func (m *mockRetryableAction) SetError(err error) {
	m.Called(err)
}

type mockSaver struct {
	mock.Mock
}

func (m *mockSaver) SetQueue(a []fleetapi.ScheduledAction) {
	m.Called(a)
}
func (m *mockSaver) Save() error {
	args := m.Called()
	return args.Error(0)
}

func TestActionDispatcher(t *testing.T) {
	detailsSetter := func(upgradeDetails *details.Details) {}
	ack := noop.New()
	log, _ := loggertest.New("TestActionDispatcher")
	t.Run("Success to dispatch multiples events", func(t *testing.T) {
		ctx := context.Background()
		def := &mockHandler{}
		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		success1 := &mockHandler{}
		success2 := &mockHandler{}

		err = d.Register(&mockAction{}, success1)
		require.NoError(t, err)
		err = d.Register(&mockOtherAction{}, success2)
		require.NoError(t, err)

		action1 := &mockAction{}
		action1.On("Type").Return("action")
		action1.On("ID").Return("id")
		action2 := &mockOtherAction{}
		action2.On("Type").Return("action")
		action2.On("ID").Return("id")

		// TODO better matching for actions
		success1.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		success2.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

		dispatchCtx, cancelFn := context.WithCancel(ctx)
		defer cancelFn()
		go d.Dispatch(dispatchCtx, detailsSetter, ack, action1, action2)
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}

		success1.AssertExpectations(t)
		success2.AssertExpectations(t)
		def.AssertNotCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
		saver.AssertExpectations(t)
	})

	t.Run("Unknown action are caught by the unknown handler", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		ctx := context.Background()

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)
		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		action := &mockOtherAction{}
		action.On("Type").Return("action")
		action.On("ID").Return("id")

		dispatchCtx, cancelFn := context.WithCancel(ctx)
		defer cancelFn()
		go d.Dispatch(dispatchCtx, detailsSetter, ack, action)
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}

		def.AssertExpectations(t)
		saver.AssertExpectations(t)
	})

	t.Run("Could not register two handlers on the same action", func(t *testing.T) {
		success1 := &mockHandler{}
		success2 := &mockHandler{}

		def := &mockHandler{}

		saver := &mockSaver{}

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		err = d.Register(&mockAction{}, success1)
		require.NoError(t, err)

		err = d.Register(&mockAction{}, success2)
		require.Error(t, err)
		saver.AssertExpectations(t)
	})

	t.Run("Dispatched action is queued", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)
		err = d.Register(&mockAction{}, def)
		require.NoError(t, err)

		action1 := &mockAction{}
		action1.On("Type").Return("action")
		action1.On("ID").Return("id")
		action2 := &mockScheduledAction{}
		action2.On("StartTime").Return(time.Now().Add(time.Hour), nil)
		action2.On("Type").Return("action")
		action2.On("ID").Return("id")

		dispatchCtx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()
		go d.Dispatch(dispatchCtx, detailsSetter, ack, action1, action2)
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		def.AssertExpectations(t)
		saver.AssertExpectations(t)
	})

	t.Run("Cancel queued upgrade action", func(t *testing.T) {
		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()

		upgradeAction := &fleetapi.ActionUpgrade{
			ActionID:         "upgrade-action-id",
			ActionType:       fleetapi.ActionTypeUpgrade,
			ActionStartTime:  time.Now().Add(2 * time.Minute).Format(time.RFC3339),
			ActionExpiration: time.Now().Add(3 * time.Minute).Format(time.RFC3339),
			Data: fleetapi.ActionUpgradeData{
				Version: "9.3.0",
			},
		}

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{upgradeAction}, saver)
		require.NoError(t, err)

		action := &fleetapi.ActionCancel{
			ActionType: fleetapi.ActionTypeCancel,
			ActionID:   "id",
			Data: fleetapi.ActionCancelData{
				TargetID: "upgrade-action-id",
			},
		}

		dispatchCtx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()

		def := &mockHandler{}

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		err = d.Register(&fleetapi.ActionCancel{}, handlers.NewCancel(log, actionQueue))
		require.NoError(t, err, "error registering cancel handler")

		dispatchCompleted := make(chan struct{})
		go func() {
			d.Dispatch(dispatchCtx, detailsSetter, ack, action)
			dispatchCompleted <- struct{}{}
		}()

		select {
		case err := <-d.Errors():
			t.Fatalf("Unexpected error: %v", err)
		case <-dispatchCompleted:
			// OK, expected to complete the dispatch without blocking on the errors channel
		}

		def.AssertExpectations(t)
		saver.AssertExpectations(t)
	})

	t.Run("Retrieve actions from queue", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Twice()

		action1 := &mockScheduledAction{}
		action1.On("StartTime").Return(time.Time{}, fleetapi.ErrNoStartTime)
		action1.On("Expiration").Return(time.Now().Add(time.Hour), fleetapi.ErrNoExpiration)
		action1.On("Type").Return(fleetapi.ActionTypeCancel)
		action1.On("ID").Return("id")

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)
		actionQueue.Add(action1, time.Now().UTC().Add(-time.Hour).Unix())

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)
		err = d.Register(&fleetapi.ActionCancel{}, def)
		require.NoError(t, err)

		action2 := &fleetapi.ActionCancel{
			ActionID:   "id",
			ActionType: fleetapi.ActionTypeCancel,
		}
		dispatchCtx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()
		go d.Dispatch(dispatchCtx, detailsSetter, ack, action2)
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		def.AssertExpectations(t)
		saver.AssertExpectations(t)
	})

	t.Run("Retrieve no actions from queue", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil)

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)
		err = d.Register(&mockAction{}, def)
		require.NoError(t, err)

		dispatchCtx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()

		dispatchCompleted := make(chan struct{})
		go func() {
			d.Dispatch(dispatchCtx, detailsSetter, ack)
			close(dispatchCompleted)
		}()
		select {
		case err := <-d.Errors():
			t.Fatalf("Unexpected error: %v", err)
		case <-dispatchCompleted:
		}
		def.AssertNotCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
		saver.AssertExpectations(t)
	})

	t.Run("Dispatch of a retryable action returns an error", func(t *testing.T) {
		testError := errors.New("test error")
		def := &mockHandler{}
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(testError).Once()

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Times(2)
		saver.On("SetQueue", mock.Anything).Times(2)
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)
		err = d.Register(&mockRetryableAction{}, def)
		require.NoError(t, err)

		action := &mockRetryableAction{}
		action.On("Type").Return("action")
		action.On("ID").Return("id")
		action.On("StartTime").Return(time.Time{}, fleetapi.ErrNoStartTime).Once()
		action.On("SetError", mock.Anything).Once()
		action.On("RetryAttempt").Return(0).Once()
		action.On("SetRetryAttempt", 1).Once()
		action.On("SetStartTime", mock.Anything).Once()
		action.On("GetError").Return(testError).Once()

		dispatchCtx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()
		go d.Dispatch(dispatchCtx, detailsSetter, ack, action)
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error: %v", err)
		}
		def.AssertExpectations(t)
		action.AssertExpectations(t)
		saver.AssertExpectations(t)
	})

	t.Run("Dispatch multiple events returns one error", func(t *testing.T) {
		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		action1 := &mockAction{}
		action1.On("Type").Return("action")
		action1.On("ID").Return("id")

		action2 := &mockAction{}
		action2.On("Type").Return("action")
		action2.On("ID").Return("id")

		dispatchCtx, cancelFn := context.WithCancel(context.Background())
		defer cancelFn()

		def := &mockHandler{}
		def.On("Handle", dispatchCtx, action1, ack).Return(errors.New("first error")).Once()
		def.On("Handle", dispatchCtx, action2, ack).Return(errors.New("second error")).Once()

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		dispatchCompleted := make(chan struct{})
		go func() {
			d.Dispatch(dispatchCtx, detailsSetter, ack, action1, action2)
			dispatchCompleted <- struct{}{}
		}()

		// First, assert that the Dispatch method puts one error - the second one - on the error channel.
		select {
		case err := <-d.Errors():
			assert.EqualError(t, err, "second error")
		case <-dispatchCompleted:
			t.Fatal("Expected error")
		}

		// Second, assert that the Dispatch method completes without putting anything else on the error channel.
		select {
		case err := <-d.Errors():
			t.Fatalf("unexpected error on the error channel: %v", err)
		case <-dispatchCompleted:
			// Expecting the dispatch to complete.
		}

		def.AssertExpectations(t)
	})

	t.Run("Dispatch multiples events in separate batch returns one error second one resets it", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(errors.New("test error")).Once()
		def.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Times(2)
		saver.On("SetQueue", mock.Anything).Times(2)
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)
		err = d.Register(&mockAction{}, def)
		require.NoError(t, err)

		action1 := &mockAction{}
		action1.On("Type").Return("action")
		action1.On("ID").Return("id")
		action2 := &mockAction{}
		action2.On("Type").Return("action")
		action2.On("ID").Return("id")

		// Kind of a dirty work around to test an error return.
		// launch in another routing and sleep to check if an error is generated
		dispatchCtx1, cancelFn1 := context.WithCancel(context.Background())
		defer cancelFn1()
		go d.Dispatch(dispatchCtx1, detailsSetter, ack, action1)
		select {
		case err := <-d.Errors():
			if err == nil {
				t.Fatal("Expecting error")
			}
		case <-time.After(300 * time.Millisecond):
		}

		dispatchCtx2, cancelFn2 := context.WithCancel(context.Background())
		defer cancelFn2()
		go d.Dispatch(dispatchCtx2, detailsSetter, ack, action2)
		select {
		case err := <-d.Errors():
			if err != nil {
				t.Fatal("Unexpected error")
			}
		case <-time.After(300 * time.Millisecond):
		}

		def.AssertExpectations(t)
	})

	t.Run("report next scheduled upgrade", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle",
			mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Twice()
		action := &fleetapi.ActionUpgrade{
			ActionID:         "id",
			ActionType:       fleetapi.ActionTypeUpgrade,
			ActionStartTime:  time.Now().Add(2 * time.Minute).Format(time.RFC3339),
			ActionExpiration: time.Now().Add(3 * time.Minute).Format(time.RFC3339),
			Data: fleetapi.ActionUpgradeData{
				Version: "9.3.0",
			},
		}

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		var gotDetails *details.Details
		detailsSetter := func(upgradeDetails *details.Details) {
			gotDetails = upgradeDetails
		}

		d.Dispatch(context.Background(), detailsSetter, ack, action)
		select {
		case err := <-d.Errors():
			if err != nil {
				t.Errorf("Unexpected error from Dispatch: %v", err)
			}
		default:
		}

		require.NotNilf(t, gotDetails, "upgrade details should have been set")
		assert.Equal(t, gotDetails.State, details.StateScheduled)
		assert.NotZerof(t, gotDetails.Metadata.ScheduledAt, "upgrade details metadata must have the ScheduledAt set")
	})

	t.Run("report next scheduled upgrade if there is a valid and an expired upgrade action", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle",
			mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Twice()

		expiredAction := &fleetapi.ActionUpgrade{
			ActionID:         "id-expired",
			ActionType:       fleetapi.ActionTypeUpgrade,
			ActionStartTime:  time.Now().Add(-5 * time.Minute).Format(time.RFC3339),
			ActionExpiration: time.Now().Add(-3 * time.Minute).Format(time.RFC3339),
		}

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{expiredAction}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		var gotDetails *details.Details
		detailsSetter := func(upgradeDetails *details.Details) {
			gotDetails = upgradeDetails
		}

		action := &fleetapi.ActionUpgrade{
			ActionID:         "id",
			ActionType:       fleetapi.ActionTypeUpgrade,
			ActionStartTime:  time.Now().Add(2 * time.Minute).Format(time.RFC3339),
			ActionExpiration: time.Now().Add(3 * time.Minute).Format(time.RFC3339),
		}

		d.Dispatch(context.Background(), detailsSetter, ack, action)
		select {
		case err := <-d.Errors():
			if err != nil {
				t.Errorf("Unexpected error from Dispatch: %v", err)
			}
		default:
		}

		require.NotNilf(t, gotDetails, "upgrade details should have been set")
		assert.Equal(t, gotDetails.State, details.StateScheduled)
		assert.Equal(t, gotDetails.ActionID, "id")
	})

	t.Run("do not report upgrade details if there is no new upgrade action", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle",
			mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Twice()

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()

		actionStartTime := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second)
		actionExpiration := time.Now().UTC().Add(3 * time.Minute).Truncate(time.Second)

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{
			&fleetapi.ActionUpgrade{
				ActionID:         "my action ID",
				ActionType:       fleetapi.ActionTypeUpgrade,
				ActionStartTime:  actionStartTime.Format(time.RFC3339),
				ActionExpiration: actionExpiration.Format(time.RFC3339),
			},
		}, saver)
		require.NoError(t, err)

		var gotDetails *details.Details
		detailsSetter := func(upgradeDetails *details.Details) {
			gotDetails = upgradeDetails
		}

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		d.Dispatch(context.Background(), detailsSetter, ack)
		select {
		case err := <-d.Errors():
			if err != nil {
				t.Errorf("Unexpected error from Dispatch: %v", err)
			}
		default:
		}

		assert.Nil(t, gotDetails, "upgrade details should match")
	})

	t.Run("set upgrade to failed if the action expires", func(t *testing.T) {
		def := &mockHandler{}
		def.On("Handle",
			mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Twice()
		expired := &fleetapi.ActionUpgrade{
			ActionID:         "id-expired",
			ActionType:       fleetapi.ActionTypeUpgrade,
			ActionStartTime:  time.Now().Add(-5 * time.Minute).Format(time.RFC3339),
			ActionExpiration: time.Now().Add(-3 * time.Minute).Format(time.RFC3339),
		}

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Twice()
		saver.On("SetQueue", mock.Anything).Twice()
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{expired}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		var gotDetails *details.Details
		detailsSetter := func(upgradeDetails *details.Details) {
			gotDetails = upgradeDetails
		}

		d.Dispatch(context.Background(), detailsSetter, ack)
		select {
		case err := <-d.Errors():
			if err != nil {
				t.Errorf("Unexpected error from Dispatch: %v", err)
			}
		default:
		}

		require.NotNilf(t, gotDetails, "upgrade details cannot be nil")
		assert.Equal(t, details.StateFailed, gotDetails.State)
		assert.NotEmptyf(t, gotDetails.Metadata.ErrorMsg, "want an error message, got none")
		assert.Equalf(t, expired.ActionID, gotDetails.ActionID, "action id must be the same")

		// re-run dispatch and make sure that upgrade details do not clear (expired upgrade details should persist)
		var shouldNotSetDetails error
		detailsSetter = func(upgradeDetails *details.Details) {
			shouldNotSetDetails = errors.New("detailsSetter called")
		}

		// at the next dispatch expired upgrade details should go away
		d.Dispatch(context.Background(), detailsSetter, ack)
		select {
		case err := <-d.Errors():
			if err != nil {
				t.Errorf("Unexpected error from Dispatch: %v", err)
			}
		default:
		}
		require.NoError(t, shouldNotSetDetails, "set upgrade details should not be called")
	})

	t.Run("check that failed upgrade actions do not block newer ones from dispatching", func(t *testing.T) {
		// we start by dispatching a scheduled upgrade action
		ctx := t.Context()
		handlerErr := errors.New("text handler error")

		def := &mockHandler{}
		def.On("Handle",
			mock.Anything, mock.Anything, mock.Anything).
			Return(handlerErr).Once()

		saver := &mockSaver{}
		saver.On("Save").Return(nil).Times(4)
		saver.On("SetQueue", mock.Anything).Times(4)
		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		err = d.Register(&fleetapi.ActionUpgrade{}, def)
		require.NoError(t, err)

		var gotDetails *details.Details
		detailsSetter := func(upgradeDetails *details.Details) {
			gotDetails = upgradeDetails
		}

		initialScheduledUpgradeAction := &fleetapi.ActionUpgrade{
			ActionID:        "scheduled-action-id",
			ActionType:      fleetapi.ActionTypeUpgrade,
			ActionStartTime: time.Now().Add(1 * time.Hour).Format(time.RFC3339),
			Data: fleetapi.ActionUpgradeData{
				Version: "9.3.0",
				Sources: []string{"https://test-uri.test.com"},
			},
		}

		dispatchDone := make(chan struct{})
		go func() {
			d.Dispatch(ctx, detailsSetter, ack, initialScheduledUpgradeAction)
			close(dispatchDone)
		}()
		select {
		case err := <-d.Errors():
			t.Fatalf("Unexpected error from Dispatch: %v", err)
		case <-dispatchDone:
		}

		// make sure that the upgrade details reported are matching our expectations
		require.NotNilf(t, gotDetails, "upgrade details should not be nil")
		assert.Equal(t, initialScheduledUpgradeAction.ActionID, gotDetails.ActionID)
		assert.Equal(t, details.StateScheduled, gotDetails.State)
		assert.Equal(t, initialScheduledUpgradeAction.Data.Version, gotDetails.TargetVersion)
		assert.Empty(t, gotDetails.Metadata.ErrorMsg)

		// affect directly the queue to get the dispatcher to actually dispatch our action
		removedItems := actionQueue.Cancel(initialScheduledUpgradeAction.ActionID)
		require.Equal(t, 1, removedItems)
		actionNewStartTime := time.Now().Add(-5 * time.Minute).UTC()
		initialScheduledUpgradeAction.ActionStartTime = actionNewStartTime.Format(time.RFC3339)
		actionQueue.Add(initialScheduledUpgradeAction, actionNewStartTime.Unix())

		go func() {
			d.Dispatch(ctx, detailsSetter, ack)
		}()
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error from Dispatch: %v", err)
		}

		// make sure that upgrade details are still reported as scheduled but with a non-empty error
		require.NotNilf(t, gotDetails, "upgrade details should not be nil")
		assert.Equal(t, initialScheduledUpgradeAction.ActionID, gotDetails.ActionID)
		assert.Equal(t, details.StateScheduled, gotDetails.State)
		assert.Equal(t, initialScheduledUpgradeAction.Data.Version, gotDetails.TargetVersion)
		assert.NotEmpty(t, gotDetails.Metadata.ErrorMsg)

		// issue a brand-new upgrade action
		newUpgradeAction := &fleetapi.ActionUpgrade{
			ActionID:   "upgrade-action-id",
			ActionType: fleetapi.ActionTypeUpgrade,
			Data: fleetapi.ActionUpgradeData{
				Version: "9.3.0",
				Sources: []string{"https://test-uri.test.com"},
			},
		}
		def.On("Handle",
			mock.Anything, mock.Anything, mock.Anything).
			Return(nil).Once()

		detailsSetter = func(upgradeDetails *details.Details) {
			gotDetails = upgradeDetails
		}
		go func() {
			d.Dispatch(ctx, detailsSetter, ack, newUpgradeAction)
		}()
		if err := <-d.Errors(); err != nil {
			t.Fatalf("Unexpected error from Dispatch: %v", err)
		}
		require.Nil(t, gotDetails)

		// make sure that the action queue doesn't have any actions
		assert.Empty(t, actionQueue.Actions())
		def.AssertExpectations(t)
		saver.AssertExpectations(t)
	})
}

func Test_ActionDispatcher_scheduleRetry(t *testing.T) {
	ack := noop.New()
	def := &mockHandler{}

	t.Run("no more attempts", func(t *testing.T) {
		saver := &mockSaver{}

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		action := &mockRetryableAction{}
		action.On("ID").Return("id")
		action.On("RetryAttempt").Return(len(d.rt.steps)).Once()
		action.On("SetRetryAttempt", mock.Anything).Once()
		action.On("Type").Return(fleetapi.ActionTypeUpgrade).Once()
		action.On("GetError").Return(nil).Once()

		upgradeDetailsNeedUpdate := false
		d.scheduleRetry(context.Background(), action, ack, &upgradeDetailsNeedUpdate)
		assert.False(t, upgradeDetailsNeedUpdate)

		saver.AssertExpectations(t)
		action.AssertExpectations(t)
	})

	t.Run("schedule an attempt", func(t *testing.T) {
		saver := &mockSaver{}
		saver.On("Save").Return(nil).Once()
		saver.On("SetQueue", mock.Anything).Once()

		actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
		require.NoError(t, err)

		d, err := New(nil, t.TempDir(), def, actionQueue)
		require.NoError(t, err)

		action := &mockRetryableAction{}
		action.On("ID").Return("id")
		action.On("RetryAttempt").Return(0).Once()
		action.On("SetRetryAttempt", 1).Once()
		action.On("SetStartTime", mock.Anything).Once()
		action.On("Type").Return(fleetapi.ActionTypeUpgrade).Times(3)
		action.On("GetError").Return(nil).Once()

		upgradeDetailsNeedUpdate := false
		d.scheduleRetry(context.Background(), action, ack, &upgradeDetailsNeedUpdate)
		assert.True(t, upgradeDetailsNeedUpdate)

		saver.AssertExpectations(t)
		action.AssertExpectations(t)
	})
}

func TestGetQueuedUpgradeDetails(t *testing.T) {
	now := time.Now().UTC()
	later := now.Add(3 * time.Hour)
	laterTruncate := later.Truncate(time.Second)
	muchLater := later.Add(3 * time.Hour)
	before := now.Add(-3 * time.Hour)

	cases := map[string]struct {
		actions           []fleetapi.ScheduledAction
		expectedDetails   *details.Details
		expectedErrLogMsg string
	}{
		"no_scheduled_upgrades": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID: "action1",
					Data: fleetapi.ActionUpgradeData{
						Version: "8.12.3",
					},
				},
			},
			expectedErrLogMsg: "failed to get start time for scheduled upgrade action [id = action1]",
		},
		"one_scheduled_upgrade": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID:         "action2",
					ActionStartTime:  later.Format(time.RFC3339),
					ActionExpiration: muchLater.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.0",
					},
				},
			},
			expectedDetails: &details.Details{
				TargetVersion: "8.13.0",
				State:         details.StateScheduled,
				ActionID:      "action2",
				Metadata: details.Metadata{
					ScheduledAt: &laterTruncate,
				},
			},
		},
		"one_scheduled_upgrade_but_expired": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID:         "action1",
					ActionStartTime:  before.Format(time.RFC3339),
					ActionExpiration: before.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.0",
					},
				},
			},
			expectedDetails: &details.Details{
				TargetVersion: "8.13.0",
				State:         details.StateFailed,
				ActionID:      "action1",
				Metadata: details.Metadata{
					ErrorMsg: fmt.Sprintf(`upgrade action "action1" expired on %s`, before.Format(time.RFC3339)),
				},
			},
		},
		"many_scheduled_upgrades": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID:         "action3",
					ActionStartTime:  muchLater.Format(time.RFC3339),
					ActionExpiration: muchLater.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.14.1",
					},
				},
				&fleetapi.ActionUpgrade{
					ActionID:         "action4",
					ActionStartTime:  later.Format(time.RFC3339),
					ActionExpiration: muchLater.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.5",
					},
				},
			},
			expectedDetails: &details.Details{
				TargetVersion: "8.13.5",
				State:         details.StateScheduled,
				ActionID:      "action4",
				Metadata: details.Metadata{
					ScheduledAt: &laterTruncate,
				},
			},
		},
		"many_scheduled_actions_one_upgrade": {
			actions: []fleetapi.ScheduledAction{
				&mockScheduledAction{},
				&fleetapi.ActionUpgrade{
					ActionID:         "action4",
					ActionStartTime:  later.Format(time.RFC3339),
					ActionExpiration: muchLater.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.5",
					},
				},
				&mockScheduledAction{},
			},
			expectedDetails: &details.Details{
				TargetVersion: "8.13.5",
				State:         details.StateScheduled,
				ActionID:      "action4",
				Metadata: details.Metadata{
					ScheduledAt: &laterTruncate,
				},
			},
		},
		"invalid_time_scheduled_upgrade": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID:        "action1",
					ActionStartTime: "invalid",
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.2",
					},
				},
			},
			expectedErrLogMsg: "failed to get start time for scheduled upgrade action [id = action1]",
		},
		"invalid_expiration_time_upgrade": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID:         "action1",
					ActionExpiration: "invalid",
					ActionStartTime:  later.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.2",
					},
				},
			},
			expectedErrLogMsg: "failed to get expiration time for scheduled upgrade action [id = action1]",
		},
		"no_expiration_time_upgrade": {
			actions: []fleetapi.ScheduledAction{
				&fleetapi.ActionUpgrade{
					ActionID:         "action1",
					ActionExpiration: "",
					ActionStartTime:  later.Format(time.RFC3339),
					Data: fleetapi.ActionUpgradeData{
						Version: "8.13.2",
					},
				},
			},
			expectedDetails: &details.Details{
				TargetVersion: "8.13.2",
				State:         details.StateScheduled,
				ActionID:      "action1",
				Metadata: details.Metadata{
					ScheduledAt: &laterTruncate,
				},
			},
		},
	}

	saver := &mockSaver{}
	saver.On("Save").Return(nil).Once()
	saver.On("SetQueue", mock.Anything).Once()

	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			actionQueue, err := queue.NewActionQueue([]fleetapi.ScheduledAction{}, saver)
			require.NoError(t, err)

			for _, action := range test.actions {
				actionQueue.Add(action, now.UnixMilli())
			}

			log, obs := loggertest.New("report_next_upgrade_details")
			actualDetails := GetScheduledUpgradeDetails(log, actionQueue.Actions(), now)

			if test.expectedDetails == nil {
				assert.Nil(t, actualDetails)
			} else {
				assert.True(t, test.expectedDetails.Equals(actualDetails))
			}

			logs := obs.TakeAll()
			if test.expectedErrLogMsg != "" {
				assert.Len(t, logs, 1)
				assert.Equal(t, zapcore.ErrorLevel, logs[0].Level)
				assert.True(t, strings.HasPrefix(logs[0].Message, test.expectedErrLogMsg))
			} else {
				assert.Empty(t, logs)
			}
		})
	}
}

func newTestDispatcher(t *testing.T, queued ...fleetapi.ScheduledAction) *ActionDispatcher {
	t.Helper()
	saver := &mockSaver{}
	saver.On("SetQueue", mock.Anything).Maybe()
	saver.On("Save").Return(nil).Maybe()
	q, err := queue.NewActionQueue(queued, saver)
	require.NoError(t, err)
	d, err := New(nil, t.TempDir(), &mockHandler{}, q)
	require.NoError(t, err)
	return d
}

func TestDispatchRevertUnenrollRetry(t *testing.T) {
	detailsSetter := func(*details.Details) {}

	newDispatcher := func(t *testing.T, h *mockHandler) *ActionDispatcher {
		d := newTestDispatcher(t)
		// Make a retry due immediately.
		d.rt = &retryConfig{steps: []time.Duration{0}}
		require.NoError(t, d.Register(&fleetapi.ActionRevertUnenroll{}, h))
		return d
	}
	// dispatch runs one dispatch cycle and returns the error it reports.
	dispatch := func(t *testing.T, d *ActionDispatcher, ack acker.Acker, actions ...fleetapi.Action) error {
		t.Helper()
		done := make(chan struct{})
		go func() {
			d.Dispatch(t.Context(), detailsSetter, ack, actions...)
			close(done)
		}()
		select {
		case err := <-d.Errors():
			<-done
			return err
		case <-done:
			return nil
		}
	}

	t.Run("a failed attempt is retried locally and the retry completes the revert", func(t *testing.T) {
		revert := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		h := &mockHandler{}
		h.On("Handle", mock.Anything, revert, mock.Anything).Return(errors.New("disk full")).Once()
		h.On("Handle", mock.Anything, revert, mock.Anything).Return(nil).Once()
		d := newDispatcher(t, h)
		ack := &recordingAcker{}

		require.NoError(t, dispatch(t, d, ack, revert))
		require.Len(t, d.queue.Actions(), 1, "the failed REVERT_UNENROLL must be queued for a retry")
		assert.Equal(t, 1, revert.RetryAttempt())
		assert.Empty(t, ack.acked, "a failed attempt must not be acknowledged to Fleet")
		assert.ErrorContains(t, revert.Err, "disk full")

		// A later dispatch cycle runs the due retry; no new actions arrive from
		// Fleet, because Fleet Server does not deliver the action again.
		require.NoError(t, dispatch(t, d, ack))
		h.AssertNumberOfCalls(t, "Handle", 2)
		assert.Empty(t, d.queue.Actions(), "a successful retry leaves nothing queued")
	})

	t.Run("the failure is acknowledged once retries are exhausted", func(t *testing.T) {
		revert := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		h := &mockHandler{}
		h.On("Handle", mock.Anything, revert, mock.Anything).Return(errors.New("disk full")).Twice()
		d := newDispatcher(t, h)
		ack := &recordingAcker{}

		require.NoError(t, dispatch(t, d, ack, revert))
		assert.Empty(t, ack.acked)
		require.NoError(t, dispatch(t, d, ack))
		h.AssertNumberOfCalls(t, "Handle", 2)
		assert.Empty(t, d.queue.Actions(), "an exhausted REVERT_UNENROLL must not be queued again")
		require.Len(t, ack.acked, 1, "the final failure is acknowledged to Fleet")
		assert.ErrorContains(t, revert.Err, "disk full")
	})

	t.Run("a not-retryable failure is not retried", func(t *testing.T) {
		revert := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		h := &mockHandler{}
		h.On("Handle", mock.Anything, revert, mock.Anything).
			Return(fmt.Errorf("signature verification failed: %w", fleetapi.ErrNotRetryable)).Once()
		d := newDispatcher(t, h)
		ack := &recordingAcker{}

		require.ErrorIs(t, dispatch(t, d, ack, revert), fleetapi.ErrNotRetryable)
		assert.Empty(t, d.queue.Actions(), "a not-retryable failure must not be queued")
		assert.Empty(t, ack.acked, "a not-retryable failure must not be acknowledged")
	})

	t.Run("a queued retry that expired is routed to its handler", func(t *testing.T) {
		now := time.Now().UTC()
		revert := &fleetapi.ActionRevertUnenroll{
			ActionID:         "r1",
			ActionType:       fleetapi.ActionTypeRevertUnenroll,
			ActionStartTime:  now.Add(-time.Minute).Format(time.RFC3339),
			ActionExpiration: now.Add(-time.Second).Format(time.RFC3339),
			Retry:            1,
		}
		h := &mockHandler{}
		h.On("Handle", mock.Anything, revert, mock.Anything).Return(nil).Once()
		d := newDispatcher(t, h)
		d.queue.Add(revert, now.Add(-time.Minute).Unix())

		require.NoError(t, dispatch(t, d, &recordingAcker{}))
		h.AssertNumberOfCalls(t, "Handle", 1)
	})
}

func TestScheduleUninstallActions(t *testing.T) {
	now := time.Now().UTC()
	rfc := func(ts time.Time) string { return ts.Format(time.RFC3339) }
	start := rfc(now.Add(2 * time.Hour))

	t.Run("a future start time is honored as-is", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, start, a.ActionStartTime, "the start_time must be preserved for queueScheduledActions")
		assert.NoError(t, a.Err)
	})

	t.Run("a near-future start time is honored (no minimum grace-period window)", func(t *testing.T) {
		d := newTestDispatcher(t)
		soon := rfc(now.Add(1 * time.Minute))
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: soon}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, soon, a.ActionStartTime, "a near-future start_time must be honored, not rejected as too soon")
		assert.NoError(t, a.Err)
	})

	t.Run("a far-future start time is honored (no maximum grace-period window)", func(t *testing.T) {
		d := newTestDispatcher(t)
		far := rfc(now.Add(48 * time.Hour))
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: far}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, far, a.ActionStartTime, "a far-future start_time must be honored, not rejected as too far")
		assert.NoError(t, a.Err)
	})

	t.Run("a missing start time is honored (dispatched immediately)", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		out := d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, []fleetapi.Action{a}, out, "an uninstall without a start_time is passed through for immediate dispatch")
		assert.Empty(t, a.ActionStartTime)
		assert.NoError(t, a.Err, "a missing start_time is no longer an error")
	})

	t.Run("an already-expired action is rejected on receipt", func(t *testing.T) {
		d := newTestDispatcher(t)
		// No start_time, so it would otherwise be dispatched immediately and bypass
		// the queue's expiration check.
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionExpiration: rfc(now.Add(-time.Minute))}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime)
		require.ErrorContains(t, a.Err, "expired", "an already-expired uninstall must be fail-acked, not executed")
	})

	t.Run("a malformed expiration is rejected on receipt", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start, ActionExpiration: "not-a-time"}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime, "a malformed expiration must not be queued")
		require.ErrorContains(t, a.Err, "invalid expiration")
	})

	t.Run("a future expiration is honored", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start, ActionExpiration: rfc(now.Add(24 * time.Hour))}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, start, a.ActionStartTime, "an action with a valid future expiration must be scheduled")
		assert.NoError(t, a.Err)
	})

	t.Run("invalid signature is rejected on receipt and not scheduled", func(t *testing.T) {
		d := newTestDispatcher(t)
		d.SetUninstallSignatureVerifier(func(*fleetapi.ActionUninstall) error { return errors.New("bad signature") })
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime, "action failing signature verification must not be queued (dispatched immediately so the handler rejects it)")
	})

	t.Run("valid signature keeps the start time", func(t *testing.T) {
		d := newTestDispatcher(t)
		d.SetUninstallSignatureVerifier(func(*fleetapi.ActionUninstall) error { return nil })
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, start, a.ActionStartTime)
	})

	t.Run("duplicate of an already-queued uninstall is dropped", func(t *testing.T) {
		queued := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start}
		d := newTestDispatcher(t, queued)
		dup := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start}

		out := d.scheduleUninstallActions(now, []fleetapi.Action{dup})
		assert.Empty(t, out, "a redelivered uninstall already pending in the queue must be dropped")
	})

	t.Run("returns non-uninstall and uninstall actions for further processing", func(t *testing.T) {
		d := newTestDispatcher(t)
		other := &mockAction{}
		ua := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: start}

		out := d.scheduleUninstallActions(now, []fleetapi.Action{other, ua})
		assert.Equal(t, []fleetapi.Action{other, ua}, out, "non-duplicate actions must be returned for further processing")
		assert.Equal(t, start, ua.ActionStartTime)
	})
}

func TestMergeWithQueuedActionsExpiredUninstall(t *testing.T) {
	now := time.Now().UTC()
	rfc := func(ts time.Time) string { return ts.Format(time.RFC3339) }

	// An UNINSTALL that was valid when queued but has since expired (e.g. the host
	// was stopped while it waited out its start_time) must be routed to its handler with an
	// error so the handler fail-acks it, not silently dropped like other expired
	// queued actions: the uninstall is terminal and Fleet needs the result.
	expiredUninstall := &fleetapi.ActionUninstall{
		ActionID:         "u1",
		ActionType:       fleetapi.ActionTypeUninstall,
		ActionStartTime:  rfc(now.Add(-time.Hour)),   // due
		ActionExpiration: rfc(now.Add(-time.Minute)), // expired
	}
	d := newTestDispatcher(t, expiredUninstall)

	needUpdate := false
	out := d.mergeWithQueuedActions(now, nil, &needUpdate)

	require.Len(t, out, 1, "the expired uninstall must be returned for the handler, not dropped")
	assert.Equal(t, "u1", out[0].ID())
	require.ErrorContains(t, expiredUninstall.Err, "expired")
	assert.False(t, needUpdate, "an expired uninstall must not trigger an upgrade-details update")
}

func TestDispatchRechecksEligibilityPerHandler(t *testing.T) {
	now := time.Now().UTC()
	rfc := func(ts time.Time) string { return ts.Format(time.RFC3339) }

	t.Run("upgrade queued before an unenroll is rejected after the unenroll runs", func(t *testing.T) {
		// A scheduled UPGRADE is already queued and becomes due in the same batch as
		// a freshly received UNENROLL. The UNENROLL runs first and puts the agent
		// into the awaiting-uninstall state; the upgrade must then be rejected rather
		// than run on an unenrolled agent. The up-front gate cannot catch this
		// because it runs before the UNENROLL handler.
		queuedUpgrade := &fleetapi.ActionUpgrade{
			ActionID:        "up1",
			ActionType:      fleetapi.ActionTypeUpgrade,
			ActionStartTime: rfc(now.Add(-time.Hour)), // due
		}
		d := newTestDispatcher(t, queuedUpgrade)

		awaiting := false
		d.SetWasUnenrolled(func() bool { return awaiting })

		unenrollHandler := &mockHandler{}
		unenrollHandler.On("Handle", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { awaiting = true }).Return(nil).Once()
		require.NoError(t, d.Register(&fleetapi.ActionUnenroll{}, unenrollHandler))

		upgradeHandler := &mockHandler{}
		require.NoError(t, d.Register(&fleetapi.ActionUpgrade{}, upgradeHandler))

		unenroll := &fleetapi.ActionUnenroll{ActionID: "ue1", ActionType: fleetapi.ActionTypeUnenroll}
		acker := &recordingAcker{}
		go d.Dispatch(context.Background(), func(*details.Details) {}, acker, unenroll)
		require.NoError(t, <-d.Errors())

		unenrollHandler.AssertCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
		upgradeHandler.AssertNotCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
		assert.ErrorIs(t, queuedUpgrade.Err, errActionWhileAwaitingUninstall)
	})

	dueUninstall := func(id string) *fleetapi.ActionUninstall {
		return &fleetapi.ActionUninstall{ActionID: id, ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: rfc(now.Add(-time.Minute))}
	}
	revert := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
	unenroll := &fleetapi.ActionUnenroll{ActionID: "ue2", ActionType: fleetapi.ActionTypeUnenroll}

	// revertBatch dispatches actions on an agent awaiting uninstall with queued
	// actions. A REVERT_UNENROLL leaves the awaiting-uninstall state only when
	// reverts is true; an UNENROLL enters it. It returns the UNINSTALL handler
	// and the dispatcher.
	revertBatch := func(t *testing.T, reverts bool, queued []fleetapi.ScheduledAction, actions ...fleetapi.Action) (*mockHandler, *ActionDispatcher) {
		t.Helper()
		d := newTestDispatcher(t, queued...)

		awaiting := true
		d.SetWasUnenrolled(func() bool { return awaiting })

		revertHandler := &mockHandler{}
		revertHandler.On("Handle", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) {
				// Like the REVERT_UNENROLL handler, a revert cancels the queued
				// uninstalls.
				if reverts {
					d.queue.CancelType(fleetapi.ActionTypeUninstall)
					awaiting = false
				}
			}).Return(nil).Once()
		require.NoError(t, d.Register(&fleetapi.ActionRevertUnenroll{}, revertHandler))

		unenrollHandler := &mockHandler{}
		unenrollHandler.On("Handle", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { awaiting = true }).Return(nil).Once()
		require.NoError(t, d.Register(&fleetapi.ActionUnenroll{}, unenrollHandler))

		uninstallHandler := &mockHandler{}
		uninstallHandler.On("Handle", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		require.NoError(t, d.Register(&fleetapi.ActionUninstall{}, uninstallHandler))

		cancelHandler := &mockHandler{}
		cancelHandler.On("Handle", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				d.queue.(*queue.ActionQueue).Cancel(args.Get(1).(*fleetapi.ActionCancel).Data.TargetID)
			}).Return(nil).Maybe()
		require.NoError(t, d.Register(&fleetapi.ActionCancel{}, cancelHandler))

		go d.Dispatch(context.Background(), func(*details.Details) {}, &recordingAcker{}, actions...)
		require.NoError(t, <-d.Errors())
		return uninstallHandler, d
	}
	uninstallIDs := func(h *mockHandler) []string {
		var ids []string
		for _, c := range h.Calls {
			ids = append(ids, c.Arguments.Get(1).(fleetapi.Action).ID())
		}
		return ids
	}

	t.Run("a due queued uninstall does not run after a revert", func(t *testing.T) {
		h, d := revertBatch(t, true, []fleetapi.ScheduledAction{dueUninstall("u1")}, revert, unenroll)
		assert.Empty(t, uninstallIDs(h), "the uninstall of the reverted unenroll must not run after a new unenroll")
		assert.Empty(t, d.queue.Actions())
	})

	t.Run("a due uninstall received before a revert does not run", func(t *testing.T) {
		h, d := revertBatch(t, true, nil, dueUninstall("u1"), revert, unenroll)
		assert.Empty(t, uninstallIDs(h), "the uninstall of the reverted unenroll must not run after a new unenroll")
		assert.Empty(t, d.queue.Actions())
	})

	t.Run("a due uninstall dequeued in the part of a revert is discarded", func(t *testing.T) {
		// The revert ends the batch, so its part also dequeues the due uninstall
		// before the revert runs.
		u1 := dueUninstall("u1")
		h, d := revertBatch(t, true, []fleetapi.ScheduledAction{u1}, revert)
		assert.Empty(t, uninstallIDs(h))
		assert.Empty(t, d.queue.Actions())
		assert.NoError(t, u1.Err, "the uninstall is discarded, not rejected by the eligibility re-check")
	})

	t.Run("a due uninstall runs when the revert leaves the agent awaiting uninstall", func(t *testing.T) {
		h, _ := revertBatch(t, false, []fleetapi.ScheduledAction{dueUninstall("u1")}, revert, unenroll)
		assert.Equal(t, []string{"u1"}, uninstallIDs(h))
	})

	t.Run("a cancel received after a revert cancels a due queued uninstall", func(t *testing.T) {
		// The revert leaves the agent awaiting uninstall (for example it expired),
		// so only the CANCEL received after it stops the due uninstall.
		cancel := &fleetapi.ActionCancel{ActionID: "c1", ActionType: fleetapi.ActionTypeCancel, Data: fleetapi.ActionCancelData{TargetID: "u1"}}
		h, d := revertBatch(t, false, []fleetapi.ScheduledAction{dueUninstall("u1")}, revert, cancel)
		assert.Empty(t, uninstallIDs(h), "a cancelled uninstall must not run")
		assert.Empty(t, d.queue.Actions())
	})

	t.Run("an uninstall received after a revert is not cancelled by it", func(t *testing.T) {
		// The agent is not unenrolled when the actions after the revert are
		// received, so the uninstall is rejected on receipt and the failure is
		// acknowledged, like any uninstall received in the same batch as its
		// unenroll.
		scheduled := &fleetapi.ActionUninstall{ActionID: "u2", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: rfc(now.Add(time.Hour))}
		h, d := revertBatch(t, true, nil, revert, unenroll, scheduled)
		assert.Empty(t, uninstallIDs(h))
		assert.Empty(t, d.queue.Actions())
		assert.ErrorIs(t, scheduled.Err, errUninstallRequiresUnenroll)
	})
}

func TestSplitAfterRevertUnenroll(t *testing.T) {
	revert := func(id string) fleetapi.Action {
		return &fleetapi.ActionRevertUnenroll{ActionID: id, ActionType: fleetapi.ActionTypeRevertUnenroll}
	}
	other := func(id string) fleetapi.Action {
		return &fleetapi.ActionUnenroll{ActionID: id, ActionType: fleetapi.ActionTypeUnenroll}
	}
	ids := func(parts [][]fleetapi.Action) [][]string {
		out := make([][]string, len(parts))
		for i, p := range parts {
			out[i] = []string{}
			for _, a := range p {
				out[i] = append(out[i], a.ID())
			}
		}
		return out
	}

	assert.Equal(t, [][]string{{}}, ids(splitAfterRevertUnenroll(nil)))
	assert.Equal(t, [][]string{{"a", "b"}}, ids(splitAfterRevertUnenroll([]fleetapi.Action{other("a"), other("b")})))
	assert.Equal(t, [][]string{{"a", "r1"}, {"b"}}, ids(splitAfterRevertUnenroll([]fleetapi.Action{other("a"), revert("r1"), other("b")})))
	assert.Equal(t, [][]string{{"r1"}, {"r2"}}, ids(splitAfterRevertUnenroll([]fleetapi.Action{revert("r1"), revert("r2")})))
}

func TestReportUninstallPending(t *testing.T) {
	t.Run("reports the queued uninstall", func(t *testing.T) {
		pending := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
		d := newTestDispatcher(t, pending)

		var got *fleetapi.ActionUninstall
		called := false
		d.SetUninstallPendingObserver(func(p *fleetapi.ActionUninstall) { got = p; called = true })

		d.reportUninstallPending()
		assert.True(t, called)
		require.NotNil(t, got)
		assert.Equal(t, "u1", got.ActionID)
	})

	t.Run("reports nil when nothing is queued", func(t *testing.T) {
		d := newTestDispatcher(t)

		var got *fleetapi.ActionUninstall
		called := false
		d.SetUninstallPendingObserver(func(p *fleetapi.ActionUninstall) { got = p; called = true })

		d.reportUninstallPending()
		assert.True(t, called)
		assert.Nil(t, got)
	})

	t.Run("no observer is a no-op", func(t *testing.T) {
		d := newTestDispatcher(t)
		assert.NotPanics(t, func() { d.reportUninstallPending() })
	})
}
