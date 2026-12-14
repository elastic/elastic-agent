// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"path/filepath"
	"testing"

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
}

func (q *fakeUninstallQueue) CancelType(actionType string) int {
	q.cancelTypeArg = actionType
	return q.cancelN
}

func (q *fakeUninstallQueue) Save() error {
	q.saved = true
	return nil
}

func newRevertUnenrollStateStore(t *testing.T) *store.StateStore {
	t.Helper()
	log, _ := logger.New("", false)
	s, err := storage.NewDiskStore(filepath.Join(t.TempDir(), "state.json"))
	require.NoError(t, err)
	st, err := store.NewStateStore(log, s)
	require.NoError(t, err)
	return st
}

func TestActionRevertUnenrollHandler(t *testing.T) {
	ctx, cn := context.WithCancel(context.Background())
	defer cn()
	log, _ := logger.New("", false)

	t.Run("while awaiting uninstall clears state and cancels scheduled uninstall", func(t *testing.T) {
		st := newRevertUnenrollStateStore(t)
		st.SetAction(&fleetapi.ActionUnenroll{ActionID: "u1", ActionType: fleetapi.ActionTypeUnenroll})
		st.SetUninstallContext([]byte("signing-key"), true)
		require.NoError(t, st.Save())

		q := &fakeUninstallQueue{cancelN: 1}
		acker := &MockAcker{}
		h := NewRevertUnenroll(log, &info.AgentInfo{}, st, q, func() []byte { return nil })

		action := &fleetapi.ActionRevertUnenroll{ActionID: "r1", ActionType: fleetapi.ActionTypeRevertUnenroll}
		require.NoError(t, h.Handle(ctx, action, acker))

		assert.Nil(t, st.Action(), "the unenroll marker must be cleared so the agent leaves the awaiting-uninstall state")
		_, _, ok := st.UninstallContext()
		assert.False(t, ok, "the retained uninstall context must be cleared")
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
		require.Error(t, h.Handle(ctx, action, acker))

		require.NotNil(t, st.Action(), "state must not change when signature verification fails")
		assert.Equal(t, fleetapi.ActionTypeUnenroll, st.Action().Type())
		assert.Empty(t, q.cancelTypeArg, "the queue must not be touched when verification fails")
		assert.Empty(t, acker.Acked, "a tampered action must not be acknowledged")
	})
}
