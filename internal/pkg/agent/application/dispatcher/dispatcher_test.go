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

	t.Run("while awaiting uninstall only UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS/POLICY_CHANGE are allowed", func(t *testing.T) {
		d := &ActionDispatcher{log: log}
		d.SetWasUnenrolled(func() bool { return true })

		upgrade := &fleetapi.ActionUpgrade{ActionID: "up1", ActionType: fleetapi.ActionTypeUpgrade}
		uninstall := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall}
		cancel := &fleetapi.ActionCancel{ActionID: "c1", ActionType: fleetapi.ActionTypeCancel}
		diag := &fleetapi.ActionDiagnostics{ActionID: "d1", ActionType: fleetapi.ActionTypeDiagnostics}
		// POLICY_CHANGE resumes a re-enrolled agent; it must pass through so the
		// policy-change handler can clear the stored UNENROLL (wasUnenrolled).
		policy := &fleetapi.ActionPolicyChange{ActionID: "p1", ActionType: fleetapi.ActionTypePolicyChange}
		acker := &recordingAcker{}

		kept := d.gateUninstallActions(ctx, []fleetapi.Action{upgrade, uninstall, cancel, diag, policy}, acker)

		assert.Equal(t, []string{"u1", "c1", "d1", "p1"}, ids(kept), "allowed actions pass through")
		assert.Equal(t, []string{"up1"}, ids(acker.acked), "the disallowed action is rejected and acked")
		assert.ErrorIs(t, upgrade.Err, errActionWhileAwaitingUninstall)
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
		action.On("Type").Return(fleetapi.ActionTypeUpgrade).Twice()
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

func TestScheduleUninstallActions(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	rfc := func(ts time.Time) string { return ts.UTC().Format(time.RFC3339) }
	// A start time inside the [created+1h, created+24h] grace window.
	validStart := rfc(now.Add(2 * time.Hour))

	t.Run("start time within the grace window is preserved", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: validStart}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, validStart, a.ActionStartTime, "a valid start time must be preserved for queueScheduledActions")
		assert.NoError(t, a.Err)
	})

	t.Run("start time sooner than the minimum grace period is rejected", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: rfc(now.Add(30 * time.Minute))}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime)
		require.ErrorContains(t, a.Err, "too soon")
	})

	t.Run("start time just under the minimum, within the lower-bound tolerance, is preserved", func(t *testing.T) {
		d := newTestDispatcher(t)
		// start_time is just under created_at + minUninstallGracePeriod but within
		// the lower-bound tolerance, mirroring Kibana computing start_time = now +
		// 1h before created_at (the @timestamp) is stamped a moment later.
		start := rfc(now.Add(minUninstallGracePeriod - 30*time.Second))
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: start}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, start, a.ActionStartTime, "a start_time within the lower-bound tolerance must be preserved")
		assert.NoError(t, a.Err)
	})

	t.Run("start time below the minimum beyond the lower-bound tolerance is rejected", func(t *testing.T) {
		d := newTestDispatcher(t)
		// Outside the lower-bound tolerance below created_at + minUninstallGracePeriod.
		start := rfc(now.Add(minUninstallGracePeriod - uninstallGracePeriodLowerTolerance - time.Minute))
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: start}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime)
		require.ErrorContains(t, a.Err, "too soon")
	})

	t.Run("start time later than the maximum grace period is rejected", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: rfc(now.Add(25 * time.Hour))}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime)
		require.ErrorContains(t, a.Err, "too far")
	})

	t.Run("missing start time is rejected", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now)}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime)
		require.Error(t, a.Err, "an uninstall with no start time must be rejected")
	})

	t.Run("window is anchored on created_at, not receipt time", func(t *testing.T) {
		d := newTestDispatcher(t)
		// Created at `now` with a 2h window, but received 90m later. Anchored on
		// created_at the window is valid (2h); anchored on receipt time it would be
		// <1h and wrongly rejected.
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: validStart}
		d.scheduleUninstallActions(now.Add(90*time.Minute), []fleetapi.Action{a})
		assert.Equal(t, validStart, a.ActionStartTime, "the window must be validated against created_at, not receipt time")
		assert.NoError(t, a.Err)
	})

	t.Run("falls back to receipt time when created_at is absent", func(t *testing.T) {
		d := newTestDispatcher(t)
		valid := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: validStart}
		d.scheduleUninstallActions(now, []fleetapi.Action{valid})
		assert.Equal(t, validStart, valid.ActionStartTime)
		assert.NoError(t, valid.Err)

		tooSoon := &fleetapi.ActionUninstall{ActionID: "u2", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: rfc(now.Add(30 * time.Minute))}
		d.scheduleUninstallActions(now, []fleetapi.Action{tooSoon})
		assert.Empty(t, tooSoon.ActionStartTime)
		require.Error(t, tooSoon.Err)
	})

	t.Run("valid-window action with a past start time is kept (executes promptly)", func(t *testing.T) {
		d := newTestDispatcher(t)
		// created_at is backdated so a start_time in the past still forms a valid
		// 1h window. Such an action must be kept (queued) and run promptly, not
		// rejected as "too soon".
		created := now.Add(-2 * time.Hour)
		start := rfc(created.Add(time.Hour)) // now-1h, valid window, already due
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(created), ActionStartTime: start}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, start, a.ActionStartTime, "a valid-window action with a past start time must still be scheduled")
		assert.NoError(t, a.Err)
	})

	t.Run("already expired action with a valid window is rejected, not silently dropped", func(t *testing.T) {
		d := newTestDispatcher(t)
		// Backdated created_at makes the 1h window valid, but the action already
		// expired before receipt. It must be fail-acked (rejected) rather than
		// queued and silently dropped once dequeued as expired.
		created := now.Add(-2 * time.Hour)
		a := &fleetapi.ActionUninstall{
			ActionID:         "u1",
			ActionType:       fleetapi.ActionTypeUninstall,
			ActionCreatedAt:  rfc(created),
			ActionStartTime:  rfc(created.Add(time.Hour)),     // now-1h, valid window
			ActionExpiration: rfc(now.Add(-30 * time.Minute)), // already expired
		}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime, "already-expired action must not be queued")
		require.ErrorContains(t, a.Err, "expired")
	})

	t.Run("start time at or after expiration is rejected", func(t *testing.T) {
		d := newTestDispatcher(t)
		// Valid grace window, but the action would expire before its start time.
		a := &fleetapi.ActionUninstall{
			ActionID:         "u1",
			ActionType:       fleetapi.ActionTypeUninstall,
			ActionCreatedAt:  rfc(now),
			ActionStartTime:  validStart,
			ActionExpiration: rfc(now.Add(90 * time.Minute)),
		}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime, "action whose start time is at/after expiration must not be scheduled")
		require.ErrorContains(t, a.Err, "expiration")
	})

	t.Run("malformed expiration is rejected on receipt, not silently dropped", func(t *testing.T) {
		d := newTestDispatcher(t)
		a := &fleetapi.ActionUninstall{
			ActionID:         "u1",
			ActionType:       fleetapi.ActionTypeUninstall,
			ActionCreatedAt:  rfc(now),
			ActionStartTime:  validStart,
			ActionExpiration: "not-a-time",
		}
		out := d.scheduleUninstallActions(now, []fleetapi.Action{a})
		// A valid start_time would otherwise queue the action, and
		// mergeWithQueuedActions would later drop it on the expiration parse error
		// without acking. Reject it here so the handler fail-acks it.
		assert.Equal(t, []fleetapi.Action{a}, out)
		assert.Empty(t, a.ActionStartTime, "a malformed expiration must not be queued")
		require.ErrorContains(t, a.Err, "invalid expiration")
	})

	t.Run("invalid signature is rejected on receipt and not scheduled", func(t *testing.T) {
		d := newTestDispatcher(t)
		d.SetUninstallSignatureVerifier(func(*fleetapi.ActionUninstall) error { return errors.New("bad signature") })
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: validStart}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime, "action failing signature verification must not be queued (rejected on receipt)")
	})

	t.Run("valid signature keeps the start time", func(t *testing.T) {
		d := newTestDispatcher(t)
		d.SetUninstallSignatureVerifier(func(*fleetapi.ActionUninstall) error { return nil })
		a := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: validStart}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Equal(t, validStart, a.ActionStartTime)
	})

	t.Run("expiration applied by the signature verifier drives the expiration check", func(t *testing.T) {
		d := newTestDispatcher(t)
		// The real verifier overwrites the outer expiration with the verified
		// signed one (see managed_mode.go). Simulate it setting an expired signed
		// expiration; the dispatcher's expiration check must use it and reject the
		// action, even though the outer expiration is far in the future.
		d.SetUninstallSignatureVerifier(func(a *fleetapi.ActionUninstall) error {
			a.ActionExpiration = rfc(now.Add(-time.Hour))
			return nil
		})
		a := &fleetapi.ActionUninstall{
			ActionID:         "u1",
			ActionType:       fleetapi.ActionTypeUninstall,
			ActionCreatedAt:  rfc(now),
			ActionStartTime:  validStart,
			ActionExpiration: rfc(now.Add(24 * time.Hour)),
		}
		d.scheduleUninstallActions(now, []fleetapi.Action{a})
		assert.Empty(t, a.ActionStartTime, "the verifier-applied (signed) expiration must drive rejection")
		require.ErrorContains(t, a.Err, "expired")
	})

	t.Run("duplicate of an already-queued uninstall is dropped", func(t *testing.T) {
		queued := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionStartTime: validStart}
		d := newTestDispatcher(t, queued)
		dup := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: validStart}

		out := d.scheduleUninstallActions(now, []fleetapi.Action{dup})
		assert.Empty(t, out, "a redelivered uninstall already pending in the queue must be dropped")
	})

	t.Run("returns non-uninstall and uninstall actions for further processing", func(t *testing.T) {
		d := newTestDispatcher(t)
		other := &mockAction{}
		ua := &fleetapi.ActionUninstall{ActionID: "u1", ActionType: fleetapi.ActionTypeUninstall, ActionCreatedAt: rfc(now), ActionStartTime: validStart}

		out := d.scheduleUninstallActions(now, []fleetapi.Action{other, ua})
		assert.Equal(t, []fleetapi.Action{other, ua}, out, "non-duplicate actions must be returned for further processing")
		assert.Equal(t, validStart, ua.ActionStartTime)
	})
}

func TestMergeWithQueuedActionsExpiredUninstall(t *testing.T) {
	now := time.Now().UTC()
	rfc := func(ts time.Time) string { return ts.Format(time.RFC3339) }

	// An UNINSTALL that was valid when queued but has since expired (e.g. the host
	// was stopped during the grace period) must be routed to its handler with an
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

func TestDispatchRejectsIneligibleDequeuedUninstall(t *testing.T) {
	// A queued UNINSTALL that became ineligible in an earlier check-in (here: the
	// agent was re-enrolled, so it is no longer awaiting an uninstall) must be
	// rejected when it is dequeued, not dispatched to the uninstall handler. The
	// receipt-time gate does not see dequeued actions, so the dispatcher re-checks
	// eligibility per action just before dispatching it.
	now := time.Now().UTC()
	rfc := func(ts time.Time) string { return ts.Format(time.RFC3339) }

	queuedUninstall := &fleetapi.ActionUninstall{
		ActionID:        "u1",
		ActionType:      fleetapi.ActionTypeUninstall,
		ActionStartTime: rfc(now.Add(-time.Hour)), // due
	}
	d := newTestDispatcher(t, queuedUninstall)
	d.SetWasUnenrolled(func() bool { return false }) // re-enrolled: no longer awaiting uninstall

	handler := &mockHandler{}
	require.NoError(t, d.Register(&fleetapi.ActionUninstall{}, handler))

	acker := &recordingAcker{}
	go d.Dispatch(context.Background(), func(*details.Details) {}, acker)
	require.NoError(t, <-d.Errors())

	handler.AssertNotCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
	require.Len(t, acker.acked, 1, "the ineligible dequeued UNINSTALL must be acked as rejected")
	assert.Equal(t, "u1", acker.acked[0].ID())
	assert.ErrorIs(t, queuedUninstall.Err, errUninstallRequiresUnenroll)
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

	t.Run("uninstall queued before a re-enroll is rejected after the policy change runs", func(t *testing.T) {
		// A queued UNINSTALL becomes due in the same batch as a freshly received
		// POLICY_CHANGE that re-enrolls the agent. The POLICY_CHANGE runs first and
		// takes the agent out of the awaiting-uninstall state; the uninstall must
		// then be rejected rather than execute on a re-enrolled agent.
		queuedUninstall := &fleetapi.ActionUninstall{
			ActionID:        "u1",
			ActionType:      fleetapi.ActionTypeUninstall,
			ActionStartTime: rfc(now.Add(-time.Hour)), // due
		}
		d := newTestDispatcher(t, queuedUninstall)

		awaiting := true
		d.SetWasUnenrolled(func() bool { return awaiting })

		policyHandler := &mockHandler{}
		policyHandler.On("Handle", mock.Anything, mock.Anything, mock.Anything).
			Run(func(mock.Arguments) { awaiting = false }).Return(nil).Once()
		require.NoError(t, d.Register(&fleetapi.ActionPolicyChange{}, policyHandler))

		uninstallHandler := &mockHandler{}
		require.NoError(t, d.Register(&fleetapi.ActionUninstall{}, uninstallHandler))

		policy := &fleetapi.ActionPolicyChange{ActionID: "p1", ActionType: fleetapi.ActionTypePolicyChange}
		acker := &recordingAcker{}
		go d.Dispatch(context.Background(), func(*details.Details) {}, acker, policy)
		require.NoError(t, <-d.Errors())

		policyHandler.AssertCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
		uninstallHandler.AssertNotCalled(t, "Handle", mock.Anything, mock.Anything, mock.Anything)
		assert.ErrorIs(t, queuedUninstall.Err, errUninstallRequiresUnenroll)
	})
}

func TestDispatchCancelsQueuedUninstallOnReenroll(t *testing.T) {
	now := time.Now().UTC()
	rfc := func(ts time.Time) string { return ts.Format(time.RFC3339) }

	// A scheduled UNINSTALL is waiting out its grace period (future start_time) in
	// the queue when the agent is re-enrolled (no longer awaiting uninstall). It
	// must be cancelled and fail-acked, not left to fire later or keep the agent
	// reporting "Uninstall pending".
	queuedUninstall := &fleetapi.ActionUninstall{
		ActionID:        "u1",
		ActionType:      fleetapi.ActionTypeUninstall,
		ActionStartTime: rfc(now.Add(time.Hour)), // not yet due
	}
	d := newTestDispatcher(t, queuedUninstall)
	d.SetWasUnenrolled(func() bool { return false }) // re-enrolled: no longer awaiting uninstall

	var pending *fleetapi.ActionUninstall
	observed := false
	d.SetUninstallPendingObserver(func(p *fleetapi.ActionUninstall) { pending = p; observed = true })

	acker := &recordingAcker{}
	// No fresh actions and the uninstall is not due, so Dispatch returns without
	// writing to the errors channel.
	d.Dispatch(context.Background(), func(*details.Details) {}, acker)

	require.Len(t, acker.acked, 1, "the cancelled uninstall must be fail-acked so Fleet learns it will not run")
	assert.Equal(t, "u1", acker.acked[0].ID())
	assert.ErrorIs(t, queuedUninstall.Err, errUninstallCancelledByReenroll)
	assert.Empty(t, d.queue.Actions(), "the uninstall must be removed from the queue")
	assert.True(t, observed, "the uninstall-pending observer must run")
	assert.Nil(t, pending, "no uninstall should be reported pending after cancellation")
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
