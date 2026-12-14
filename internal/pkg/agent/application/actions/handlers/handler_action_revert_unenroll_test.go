// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage/store"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

// fakeUninstallQueue records CancelType/Save calls for the RevertUnenroll
// handler tests.
type fakeUninstallQueue struct {
	cancelN       int
	cancelTypeArg string
	saved         bool
	saveErr       error
}

func (q *fakeUninstallQueue) CancelType(actionType string) int {
	q.cancelTypeArg = actionType
	return q.cancelN
}

func (q *fakeUninstallQueue) Save() error {
	if q.saveErr != nil {
		return q.saveErr
	}
	q.saved = true
	return nil
}

// failingDiskStore is a disk store whose Save fails while fail is set.
type failingDiskStore struct {
	storage.Storage
	fail bool
}

func (s *failingDiskStore) Save(r io.Reader) error {
	if s.fail {
		return errors.New("disk full")
	}
	return s.Storage.Save(r)
}

func newRevertUnenrollStateStore(t *testing.T) *store.StateStore {
	t.Helper()
	st, _ := newRevertUnenrollStateStoreWithDisk(t)
	return st
}

func newRevertUnenrollStateStoreWithDisk(t *testing.T) (*store.StateStore, *failingDiskStore) {
	t.Helper()
	log, _ := logger.New("", false)
	s, err := storage.NewDiskStore(filepath.Join(t.TempDir(), "state.json"))
	require.NoError(t, err)
	disk := &failingDiskStore{Storage: s}
	st, err := store.NewStateStore(log, disk)
	require.NoError(t, err)
	return st, disk
}

// reloadStateStore returns a state store freshly loaded from disk, as after an
// agent restart.
func reloadStateStore(t *testing.T, disk *failingDiskStore) *store.StateStore {
	t.Helper()
	log, _ := logger.New("", false)
	st, err := store.NewStateStore(log, disk.Storage)
	require.NoError(t, err)
	return st
}

func TestActionRevertUnenrollHandler(t *testing.T) {
	ctx, cn := context.WithCancel(context.Background())
	defer cn()
	log, _ := logger.New("", false)

	t.Run("while awaiting uninstall leaves the awaiting state and cancels scheduled uninstall", func(t *testing.T) {
		st := newRevertUnenrollStateStore(t)
		st.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		st.SetUninstallContext([]byte("signing-key"), true)
		require.NoError(t, st.Save())

		q := &fakeUninstallQueue{cancelN: 1}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })
		reverted := 0
		h.SetRevertedFn(func() { reverted++ })

		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		require.NoError(t, h.Handle(ctx, action, acker))

		assert.Equal(t, 1, reverted, "the reverted function must be called once the transition is persisted")
		assert.Nil(t, st.Action(), "the unenroll marker must be cleared so the agent leaves the awaiting-uninstall state")
		key, _, ok := st.UninstallContext()
		assert.True(t, ok, "the retained uninstall context must be kept, its key verifies actions until a policy is applied")
		assert.Equal(t, []byte("signing-key"), key)
		assert.Equal(t, fleetapi.ActionTypeUninstall, q.cancelTypeArg, "a scheduled uninstall must be cancelled")
		assert.True(t, q.saved, "the action queue must be persisted after cancelling")
		require.Len(t, acker.Acked, 1)
		assert.Equal(t, "r1", acker.Acked[0].ID())
	})

	t.Run("when not awaiting uninstall it is a no-op", func(t *testing.T) {
		st := newRevertUnenrollStateStore(t)
		policy := &fleetapi.ActionPolicyChange{ActionID: "p1", ActionType: fleetapi.ActionTypePolicyChange}
		st.SetAction(policy)
		require.NoError(t, st.Save())

		q := &fakeUninstallQueue{cancelN: 0}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })

		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		require.NoError(t, h.Handle(ctx, action, acker))

		require.NotNil(t, st.Action(), "a non-awaiting agent's action must be left untouched")
		assert.Equal(t, fleetapi.ActionTypePolicyChange, st.Action().Type())
		assert.Empty(t, q.cancelTypeArg, "no queue cancellation when the agent is not awaiting uninstall")
		require.Len(t, acker.Acked, 1, "the action is still acknowledged")
	})

	t.Run("rejects an action that fails signature verification", func(t *testing.T) {
		st := newRevertUnenrollStateStore(t)
		st.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		st.SetUninstallContext([]byte("signing-key"), true)
		require.NoError(t, st.Save())

		q := &fakeUninstallQueue{cancelN: 1}
		acker := &MockAcker{}
		// A signing key is configured (tamper protection) but the action is not
		// signed, so verification must fail.
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return []byte("signing-key") })

		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		require.ErrorIs(t, h.Handle(ctx, action, acker), fleetapi.ErrNotRetryable,
			"a failed signature verification must not be retried")

		require.NotNil(t, st.Action(), "state must not change when signature verification fails")
		assert.Equal(t, fleetapi.ActionTypeUnenroll, st.Action().Type())
		assert.Empty(t, q.cancelTypeArg, "the queue must not be touched when verification fails")
		assert.Empty(t, acker.Acked, "a tampered action must not be acknowledged")
	})

	awaitingStateStore := func(t *testing.T) *store.StateStore {
		st := newRevertUnenrollStateStore(t)
		st.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		st.SetUninstallContext([]byte("signing-key"), true)
		require.NoError(t, st.Save())
		return st
	}
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)

	expirationCases := []struct {
		name   string
		action func(t *testing.T) *fleetapi.ActionRevertUnenroll
		errMsg string
	}{
		{
			name: "expired action acks the failure without changing state",
			action: func(t *testing.T) *fleetapi.ActionRevertUnenroll {
				return &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll, ActionExpiration: past}
			},
			errMsg: "expired at",
		},
		{
			name: "invalid expiration acks the failure without changing state",
			action: func(t *testing.T) *fleetapi.ActionRevertUnenroll {
				return &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll, ActionExpiration: "not-a-timestamp"}
			},
			errMsg: "invalid expiration",
		},
		{
			name: "signed expired action with a tampered future outer expiration is rejected",
			action: func(t *testing.T) *fleetapi.ActionRevertUnenroll {
				// The agents list must contain the agent ID, which is empty for
				// &info.AgentInfo{}. Without a validation key the signed envelope
				// is still parsed and its expiration used.
				envelope, err := json.Marshal(map[string]any{
					"action_id":  "r1",
					"type":       fleetapi.ActionTypeRevertUnenroll,
					"agents":     []string{""},
					"expiration": past,
				})
				require.NoError(t, err)
				return &fleetapi.ActionRevertUnenroll{
					ActionID:         "r1",
					ActionType:       fleetapi.ActionTypeRevertUnenroll,
					ActionExpiration: future,
					Signature: &fleetapi.Signed{
						Data:      base64.StdEncoding.EncodeToString(envelope),
						Signature: base64.StdEncoding.EncodeToString([]byte("signature")),
					},
				}
			},
			errMsg: "expired at",
		},
	}
	for _, tc := range expirationCases {
		t.Run(tc.name, func(t *testing.T) {
			st := awaitingStateStore(t)
			q := &fakeUninstallQueue{cancelN: 1}
			acker := &MockAcker{}
			h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })

			action := tc.action(t)
			require.NoError(t, h.Handle(ctx, action, acker))

			require.NotNil(t, st.Action(), "state must not change for a rejected action")
			assert.Equal(t, fleetapi.ActionTypeUnenroll, st.Action().Type())
			assert.Empty(t, q.cancelTypeArg, "the queue must not be touched for a rejected action")
			require.Len(t, acker.Acked, 1, "the failure is acknowledged")
			assert.ErrorContains(t, action.Err, tc.errMsg)
		})
	}

	t.Run("unexpired action is applied", func(t *testing.T) {
		st := awaitingStateStore(t)
		q := &fakeUninstallQueue{}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })

		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll, ActionExpiration: future}
		require.NoError(t, h.Handle(ctx, action, acker))

		assert.Nil(t, st.Action(), "the unenroll marker must be cleared")
		assert.NoError(t, action.Err)
		require.Len(t, acker.Acked, 1)
	})

	t.Run("a failed state save keeps the agent awaiting and the retried action completes the revert", func(t *testing.T) {
		st, disk := newRevertUnenrollStateStoreWithDisk(t)
		st.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		st.SetUninstallContext([]byte("signing-key"), true)
		require.NoError(t, st.Save())

		q := &fakeUninstallQueue{}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })
		reverted := 0
		h.SetRevertedFn(func() { reverted++ })
		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}

		disk.fail = true
		err := h.Handle(ctx, action, acker)
		require.Error(t, err)
		assert.Zero(t, reverted, "the reverted function must not be called when the save fails")
		assert.NotErrorIs(t, err, fleetapi.ErrNotRetryable, "a failed save must be retried")
		require.NotNil(t, st.Action(), "the in-memory state must not change when the save fails")
		assert.Equal(t, fleetapi.ActionTypeUnenroll, st.Action().Type())
		_, _, ok := st.UninstallContext()
		assert.True(t, ok, "the retained uninstall context must be kept when the save fails")
		assert.Empty(t, acker.Acked, "the action must not be acknowledged when the save fails")

		// The dispatcher records the error of the failed attempt on the action.
		action.SetError(err)
		disk.fail = false
		require.NoError(t, h.Handle(ctx, action, acker))
		assert.Nil(t, st.Action())
		require.Len(t, acker.Acked, 1)
		assert.NoError(t, action.Err, "a successful retry must not report the previous attempt's error")

		reloaded := reloadStateStore(t, disk)
		assert.Nil(t, reloaded.Action(), "the cleared marker must be persisted")
		_, _, ok = reloaded.UninstallContext()
		assert.True(t, ok, "the retained uninstall context must survive a restart")
	})

	t.Run("a failed queue save keeps the agent awaiting and the retried action saves the queue again", func(t *testing.T) {
		st := awaitingStateStore(t)
		q := &fakeUninstallQueue{cancelN: 1, saveErr: errors.New("disk full")}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })
		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}

		require.Error(t, h.Handle(ctx, action, acker))
		require.NotNil(t, st.Action(), "the marker must not be cleared before the queue is persisted")
		assert.Equal(t, fleetapi.ActionTypeUnenroll, st.Action().Type())
		assert.Empty(t, acker.Acked, "the action must not be acknowledged when the queue save fails")

		// The uninstall was already removed from the in-memory queue, so nothing
		// is cancelled on the retry, but the queue must still be saved.
		q.cancelN = 0
		q.saveErr = nil
		require.NoError(t, h.Handle(ctx, action, acker))
		assert.True(t, q.saved, "the queue must be saved even when nothing was cancelled")
		assert.Nil(t, st.Action())
		require.Len(t, acker.Acked, 1)
	})

	t.Run("a failed attempt records the unenroll it targets", func(t *testing.T) {
		st := awaitingStateStore(t)
		q := &fakeUninstallQueue{saveErr: errors.New("disk full")}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })
		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}

		require.Error(t, h.Handle(ctx, action, &MockAcker{}))
		assert.Equal(t, "u1", action.TargetUnenrollID, "the retry must be bound to the unenroll it found")
	})

	t.Run("a retry does not revert a later unenroll", func(t *testing.T) {
		st := newRevertUnenrollStateStore(t)
		st.SetAction(&fleetapi.ActionUnenroll{ActionID: "u2", ActionType: fleetapi.ActionTypeUnenroll})
		st.SetUninstallContext([]byte("signing-key"), true)
		require.NoError(t, st.Save())

		q := &fakeUninstallQueue{cancelN: 1}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })
		reverted := 0
		h.SetRevertedFn(func() { reverted++ })
		action := &fleetapi.ActionRevertUnenroll{
			ActionID:         "r1",
			ActionType:       fleetapi.ActionTypeRevertUnenroll,
			Retry:            1,
			TargetUnenrollID: "u1",
		}

		require.NoError(t, h.Handle(ctx, action, acker))
		require.NotNil(t, st.Action(), "a later unenroll must not be reverted")
		assert.Equal(t, "u2", st.Action().ID())
		assert.Empty(t, q.cancelTypeArg, "the uninstall of a later unenroll must not be cancelled")
		assert.Zero(t, reverted)
		require.Len(t, acker.Acked, 1, "the superseded revert is acknowledged")
		assert.ErrorContains(t, action.Err, "superseded")
	})
}
