// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage/store"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeComponentState(name string, proxiedActions []string) runtime.ComponentComponentState {
	return runtime.ComponentComponentState{
		Component: component.Component{
			InputType: name,
			Units: []component.Unit{
				{
					Type:   client.UnitTypeInput,
					Config: &proto.UnitExpectedConfig{Type: name},
				},
			},
			InputSpec: &component.InputRuntimeSpec{
				Spec: component.InputSpec{
					Name:           name,
					ProxiedActions: proxiedActions,
				},
			},
		},
	}
}

type MockActionCoordinator struct {
	st               coordinator.State
	performedActions atomic.Int64
}

func (c *MockActionCoordinator) State() coordinator.State {
	return c.st
}

func (c *MockActionCoordinator) PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error) {
	c.performedActions.Add(1)
	return nil, nil
}

func (c *MockActionCoordinator) Clear() {
	c.performedActions.Store(0)
}

type MockAcker struct {
	Acked []fleetapi.Action
}

func (m *MockAcker) Ack(_ context.Context, action fleetapi.Action) error {
	m.Acked = append(m.Acked, action)
	return nil
}

func (m *MockAcker) Commit(_ context.Context) error {
	return nil
}

func (m *MockAcker) Clear() {
	m.Acked = nil
}

func TestActionUnenrollHandler(t *testing.T) {
	ctx, cn := context.WithCancel(context.Background())
	defer cn()

	log, _ := logger.New("", false)
	coord := &MockActionCoordinator{}
	acker := &MockAcker{}

	action := &fleetapi.ActionUnenroll{
		ActionID:   "c80e9219-70bf-43d3-b8cd-b5131a771751",
		ActionType: "UNENROLL",
	}
	goodSigned := &fleetapi.Signed{
		Data:      "eyJAdGltZXN0YW1wIjoiMjAyMy0wNS0yMlQxNzoxOToyOC40NjNaIiwiZXhwaXJhdGlvbiI6IjIwMjMtMDYtMjFUMTc6MTk6MjguNDYzWiIsImFnZW50cyI6WyI3ZjY0YWI2NC1hNmM0LTQ2ZTMtODIyYS0zODUxZGVkYTJmY2UiXSwiYWN0aW9uX2lkIjoiNGYwODQ2MGYtMDE0Yy00ZDllLWJmOGEtY2FhNjQyNzRhZGU0IiwidHlwZSI6IlVORU5ST0xMIiwidHJhY2VwYXJlbnQiOiIwMC1iOTBkYTlmOGNjNzdhODk0OTc0ZWIxZTIzMGNmNjc2Yy1lOTNlNzk4YTU4ODg2MDVhLTAxIn0=",
		Signature: "MEUCIAxxsi9ff1zyV0+4fsJLqbP8Qb83tedU5iIFldtxEzEfAiEA0KUsrL7q+Fv7z6Boux3dY2P4emGi71jsMGanIZ552bM=",
	}
	action.Signed = goodSigned

	ch := make(chan coordinator.ConfigChange, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case policyChange := <-ch:
				_ = policyChange.Ack()
			}
		}
	}()

	storePath := filepath.Join(t.TempDir(), "state.json")
	s, err := storage.NewDiskStore(storePath)
	require.NoError(t, err, "failed creating DiskStore")

	st, err := store.NewStateStore(log, s)
	require.NoError(t, err)
	handler := NewUnenroll(log, coord, ch, nil, st)

	getTamperProtectionFunc := func(enabled bool) func() bool {
		return func() bool {
			return enabled
		}
	}

	tests := []struct {
		name                 string
		st                   coordinator.State
		wantErr              error // Handler error
		wantPerformedActions int64
		tamperProtectionFn   func() bool
		autoUnenroll         bool
	}{
		{
			name: "fleet unenroll with no running components",
		},
		{
			name:         "auto unenroll with no running components",
			autoUnenroll: true,
		},
		{
			name: "endpoint no dispatch",
			st: func() coordinator.State {
				return coordinator.State{
					Components: []runtime.ComponentComponentState{
						makeComponentState("endpoint", nil),
					},
				}
			}(),
		},
		{
			name: "endpoint with UNENROLL, tamper protection feature flag disabled",
			st: func() coordinator.State {
				return coordinator.State{
					Components: []runtime.ComponentComponentState{
						makeComponentState("endpoint", []string{"UNENROLL"}),
						makeComponentState("osquery", nil),
					},
				}
			}(),
			wantPerformedActions: 0,
		},
		{
			name: "endpoint with UNENROLL, tamper protection feature flag enabled",
			st: func() coordinator.State {
				return coordinator.State{
					Components: []runtime.ComponentComponentState{
						makeComponentState("endpoint", []string{"UNENROLL"}),
						makeComponentState("osquery", nil),
					},
				}
			}(),
			tamperProtectionFn:   getTamperProtectionFunc(true),
			wantPerformedActions: 1,
		},
		{
			name: "more than one UNENROLL dispatch, tamper protection feature flag disabled",
			st: func() coordinator.State {
				return coordinator.State{
					Components: []runtime.ComponentComponentState{
						makeComponentState("endpoint", []string{"UNENROLL"}),
						makeComponentState("foobar", []string{"UNENROLL", "FOOBAR"}),
						makeComponentState("osquery", nil),
					},
				}
			}(),
			wantPerformedActions: 0,
		},
		{
			name: "more than one UNENROLL dispatch, tamper protection feature flag enabled",
			st: func() coordinator.State {
				return coordinator.State{
					Components: []runtime.ComponentComponentState{
						makeComponentState("endpoint", []string{"UNENROLL"}),
						makeComponentState("foobar", []string{"UNENROLL", "FOOBAR"}),
						makeComponentState("osquery", nil),
					},
				}
			}(),
			tamperProtectionFn:   getTamperProtectionFunc(true),
			wantPerformedActions: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer acker.Clear()
			defer coord.Clear()

			coord.st = tc.st

			if tc.tamperProtectionFn == nil {
				handler.tamperProtectionFn = getTamperProtectionFunc(false)
			} else {
				handler.tamperProtectionFn = tc.tamperProtectionFn
			}

			a := new(fleetapi.ActionUnenroll)
			*a = *action
			if tc.autoUnenroll {
				a.IsDetected = true
			}
			err := handler.handle(ctx, a, acker, 100*time.Millisecond)

			require.ErrorIs(t, err, tc.wantErr)

			// autoUnenroll isn't acked
			if tc.wantErr == nil && !tc.autoUnenroll {
				require.Len(t, acker.Acked, 1)
			}
			require.Equal(t, tc.wantPerformedActions, coord.performedActions.Load())
		})
	}
}

// TestActionUnenrollHandlerGateway verifies that a Fleet-delivered UNENROLL keeps
// the fleet gateway open (so the agent can still receive the follow-up UNINSTALL
// and CANCEL), while an agent-detected unenroll closes it.
func TestActionUnenrollHandlerGateway(t *testing.T) {
	ctx, cn := context.WithCancel(context.Background())
	defer cn()

	log, _ := logger.New("", false)
	coord := &MockActionCoordinator{}
	acker := &MockAcker{}

	ch := make(chan coordinator.ConfigChange, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case cc := <-ch:
				_ = cc.Ack()
			}
		}
	}()

	s, err := storage.NewDiskStore(filepath.Join(t.TempDir(), "state.json"))
	require.NoError(t, err)
	st, err := store.NewStateStore(log, s)
	require.NoError(t, err)

	var closed atomic.Bool
	handler := NewUnenroll(log, coord, ch, []context.CancelFunc{func() { closed.Store(true) }}, st)
	handler.tamperProtectionFn = func() bool { return false }

	t.Run("fleet unenroll keeps the gateway open by default", func(t *testing.T) {
		closed.Store(false)
		a := &fleetapi.ActionUnenroll{ActionID: "u1", ActionType: "UNENROLL"}
		require.NoError(t, handler.handle(ctx, a, acker, 100*time.Millisecond))
		require.False(t, closed.Load(), "without an eligibility predicate a Fleet-delivered UNENROLL must keep the gateway open")
	})

	t.Run("eligible agent keeps the gateway open", func(t *testing.T) {
		closed.Store(false)
		handler.SetEligibleForRemoteUninstallFn(func() bool { return true })
		defer handler.SetEligibleForRemoteUninstallFn(nil)
		a := &fleetapi.ActionUnenroll{ActionID: "u2", ActionType: "UNENROLL"}
		require.NoError(t, handler.handle(ctx, a, acker, 100*time.Millisecond))
		require.False(t, closed.Load(), "an agent awaiting a remote uninstall must keep the gateway open for the follow-up UNINSTALL")
	})

	t.Run("agent-detected unenroll closes the gateway", func(t *testing.T) {
		closed.Store(false)
		handler.SetEligibleForRemoteUninstallFn(func() bool { return true })
		defer handler.SetEligibleForRemoteUninstallFn(nil)
		a := &fleetapi.ActionUnenroll{ActionID: "u3", ActionType: "UNENROLL", IsDetected: true}
		require.NoError(t, handler.handle(ctx, a, acker, 100*time.Millisecond))
		require.True(t, closed.Load(), "an agent-detected unenroll must close the gateway even when otherwise eligible")
	})

	t.Run("ineligible agent closes the gateway", func(t *testing.T) {
		closed.Store(false)
		// Not eligible for remote uninstall (e.g. unprivileged, a container, or a
		// Fleet Server host): Fleet did a legacy unenroll and no UNINSTALL is coming.
		handler.SetEligibleForRemoteUninstallFn(func() bool { return false })
		defer handler.SetEligibleForRemoteUninstallFn(nil)
		a := &fleetapi.ActionUnenroll{ActionID: "u4", ActionType: "UNENROLL"}
		require.NoError(t, handler.handle(ctx, a, acker, 100*time.Millisecond))
		require.True(t, closed.Load(), "an agent not eligible for remote uninstall must close the gateway on UNENROLL")
	})
}

// TestActionUnenrollHandlerCapturesUninstallContext verifies that a
// Fleet-delivered UNENROLL captures and persists the signature validation key
// and remote-uninstall flag before the empty unenroll policy resets them, so a
// follow-up remote UNINSTALL can still be validated, while an agent-detected
// unenroll captures nothing.
func TestActionUnenrollHandlerCapturesUninstallContext(t *testing.T) {
	ctx, cn := context.WithCancel(context.Background())
	defer cn()

	log, _ := logger.New("", false)
	coord := &MockActionCoordinator{}
	acker := &MockAcker{}

	ch := make(chan coordinator.ConfigChange, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case cc := <-ch:
				_ = cc.Ack()
			}
		}
	}()

	key := []byte("signing-key")

	newHandler := func(t *testing.T) (*Unenroll, *store.StateStore) {
		s, err := storage.NewDiskStore(filepath.Join(t.TempDir(), "state.json"))
		require.NoError(t, err)
		st, err := store.NewStateStore(log, s)
		require.NoError(t, err)
		h := NewUnenroll(log, coord, ch, nil, st)
		h.tamperProtectionFn = func() bool { return false }
		h.SetCaptureUninstallContextFn(func() ([]byte, bool) { return key, false })
		return h, st
	}

	t.Run("fleet unenroll captures and persists the context", func(t *testing.T) {
		h, st := newHandler(t)
		a := &fleetapi.ActionUnenroll{ActionID: "u1", ActionType: "UNENROLL"}
		require.NoError(t, h.handle(ctx, a, acker, 100*time.Millisecond))

		gotKey, gotRemoteUninstall, ok := st.UninstallContext()
		require.True(t, ok, "a Fleet UNENROLL must capture the uninstall context")
		require.Equal(t, key, gotKey)
		require.False(t, gotRemoteUninstall, "the captured remote-uninstall flag must be preserved")
	})

	t.Run("agent-detected unenroll captures nothing", func(t *testing.T) {
		h, st := newHandler(t)
		a := &fleetapi.ActionUnenroll{ActionID: "u2", ActionType: "UNENROLL", IsDetected: true}
		require.NoError(t, h.handle(ctx, a, acker, 100*time.Millisecond))

		_, _, ok := st.UninstallContext()
		require.False(t, ok, "an agent-detected unenroll is not part of the remote-uninstall flow")
	})
}

// failableDiskStore wraps a real disk store and fails Save calls while failSave
// is set, so a test can simulate a persistence failure and then a working retry
// against the same durable state.
type failableDiskStore struct {
	inner    *storage.DiskStore
	failSave bool
}

func (s *failableDiskStore) Save(in io.Reader) error {
	if s.failSave {
		return errors.New("disk full")
	}
	return s.inner.Save(in)
}

func (s *failableDiskStore) Load() (io.ReadCloser, error) {
	return s.inner.Load()
}

// TestActionUnenrollHandlerReturnsOnPersistError verifies that a failure to persist
// the awaiting-uninstall state aborts the unenroll before the empty policy is
// published: publishing the empty policy acknowledges the UNENROLL to Fleet, so it
// must not happen unless the state was durably saved. Because the handler uses
// SaveAction (disk-first, in-memory-on-success), a failed save must leave the
// stored state unchanged and the action retriable.
func TestActionUnenrollHandlerReturnsOnPersistError(t *testing.T) {
	ctx, cn := context.WithCancel(context.Background())
	defer cn()

	log, _ := logger.New("", false)
	coord := &MockActionCoordinator{}
	acker := &MockAcker{}
	ch := make(chan coordinator.ConfigChange, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case cc := <-ch:
				_ = cc.Ack()
			}
		}
	}()

	disk, err := storage.NewDiskStore(filepath.Join(t.TempDir(), "state.json"))
	require.NoError(t, err)
	fs := &failableDiskStore{inner: disk, failSave: true}
	st, err := store.NewStateStore(log, fs)
	require.NoError(t, err)

	handler := NewUnenroll(log, coord, ch, nil, st)
	handler.tamperProtectionFn = func() bool { return false }
	handler.SetCaptureUninstallContextFn(func() ([]byte, bool) { return []byte("k"), true })

	a := &fleetapi.ActionUnenroll{ActionID: "u1", ActionType: "UNENROLL"}

	// First attempt: persistence fails, so the handler must return an error and
	// leave the stored action unset (the agent is not marked unenrolled).
	err = handler.handle(ctx, a, acker, 100*time.Millisecond)
	require.Error(t, err, "handle must return an error when persisting the unenroll state fails")
	require.Nil(t, st.Action(), "a failed save must not mark the agent unenrolled in memory")
	assert.Empty(t, ch, "the empty policy must not be published when persistence fails")

	// Retry with persistence working: the unenroll now completes and the marker
	// is durably stored.
	fs.failSave = false
	require.NoError(t, handler.handle(ctx, a, acker, 100*time.Millisecond))
	require.NotNil(t, st.Action(), "a successful retry must record the unenroll marker")
	assert.Equal(t, fleetapi.ActionTypeUnenroll, st.Action().Type())
}
