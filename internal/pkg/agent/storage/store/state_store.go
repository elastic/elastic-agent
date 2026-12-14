// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sync"

	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

// Version is the current StateStore version. If any breaking change is
// introduced, it should be increased and a migration added.
const Version = "1"

type saver interface {
	Save(io.Reader) error
}

type saveLoader interface {
	saver
	Load() (io.ReadCloser, error)
}

// StateStore stores the agent state:
//   - the last fleet action (not all actions are stored, refer to Save for details)
//   - a queue of scheduled actions
//   - the ack token
//
// See each method documentation for details.
type StateStore struct {
	log   *logger.Logger
	store saveLoader
	dirty bool
	state state

	mx sync.RWMutex
}

type state struct {
	Version          string           `json:"version"`
	ActionSerializer actionSerializer `json:"action,omitempty"`
	// PendingAck holds an action that must be acknowledged after a restart.
	// It is stored separately from ActionSerializer so it does not clobber the
	// persisted policy-change action used to restore policy on startup.
	PendingAck actionSerializer `json:"pending_ack,omitempty"`
	AckToken   string           `json:"ack_token,omitempty"`
	Queue      actionQueue      `json:"action_queue,omitempty"`
	// UninstallContext holds the security context captured when the agent is
	// unenrolled as the first step of a remote uninstall. The unenroll applies an
	// empty policy that resets the live protection config and feature flags, so
	// the follow-up UNINSTALL could no longer be signature-verified or gated
	// without this. Persisting it lets those checks survive a restart while the
	// agent awaits the UNINSTALL.
	UninstallContext *uninstallContext `json:"uninstall_context,omitempty"`
}

// uninstallContext is the security context captured at unenroll time so the
// follow-up UNINSTALL action can still be validated. See state.UninstallContext.
type uninstallContext struct {
	// SignatureValidationKey is the agent protection signature validation key in
	// effect at unenroll time, used to verify the UNINSTALL action's signature.
	// Empty means no key was configured (unsigned actions are accepted).
	SignatureValidationKey []byte `json:"signature_validation_key,omitempty"`
	// Eligible is the uninstallable capability the agent advertised at unenroll
	// time (the remote-uninstall feature flag combined with the execution
	// preconditions). It is used to gate the follow-up UNINSTALL and to decide
	// whether the agent keeps Fleet communication open. Persisting the advertised
	// value keeps the decision stable even if a precondition (for example running
	// under the service supervisor) changes before a later start.
	Eligible bool `json:"eligible"`
}

// actionSerializer is JSON Marshaler/Unmarshaler for fleetapi.Action.
type actionSerializer struct {
	json.Marshaler
	json.Unmarshaler

	Action fleetapi.Action
}

// actionQueue stores scheduled actions to be executed and the type is needed
// to make it possible to marshal and unmarshal fleetapi.ScheduledActions.
// The fleetapi package marshal/unmarshal fleetapi.Actions, therefore it does
// not need to handle fleetapi.ScheduledAction separately. However, the store does,
// therefore the need for this type to do so.
type actionQueue []fleetapi.ScheduledAction

// NewStateStoreWithMigration creates a new state store and migrates the old ones.
func NewStateStoreWithMigration(
	ctx context.Context,
	log *logger.Logger,
	actionStorePath,
	stateStorePath string,
	storageOpts ...storage.EncryptedOptionFunc) (*StateStore, error) {
	stateDiskStore, err := storage.NewEncryptedDiskStore(
		ctx, stateStorePath, storageOpts...)
	if err != nil {
		return nil, fmt.Errorf(
			"could not create EncryptedDiskStore when creating StateStoreWithMigration: %w",
			err)
	}

	return newStateStoreWithMigration(log, actionStorePath, stateDiskStore)
}

func newStateStoreWithMigration(
	log *logger.Logger,
	actionStorePath string,
	stateStore storage.Storage) (*StateStore, error) {
	err := migrateActionStoreToStateStore(log, actionStorePath, stateStore)
	if err != nil {
		return nil, fmt.Errorf("failed migrating action store to YAML state store: %w",
			err)
	}

	err = migrateYAMLStateStoreToStateStoreV1(log, stateStore)
	if err != nil {
		return nil, fmt.Errorf("failed migrating YAML store JSON store: %w",
			err)
	}

	return NewStateStore(log, stateStore)
}

// NewStateStore creates a new state store.
func NewStateStore(log *logger.Logger, store saveLoader) (*StateStore, error) {
	// If the store exists we will read it, if an error is returned we log it
	// and return an empty store.
	reader, err := store.Load()
	if err != nil {
		log.Warnf("failed to load state store, returning empty contents: %v", err.Error())
		return &StateStore{log: log, store: store}, nil
	}
	defer reader.Close()

	st, err := readState(reader)
	if err != nil {
		return nil, fmt.Errorf("could not parse store content: %w", err)
	}

	if st.Version != Version {
		return nil, fmt.Errorf(
			"invalid state store version, current version is %q loaded store verion is %q",
			Version, st.Version)
	}

	return &StateStore{
		log:   log,
		store: store,
		state: st,
	}, nil
}

// readState parsed the content from reader as JSON to state.
// It's mostly to abstract the parsing of the data so different functions can
// reuse this.
func readState(reader io.ReadCloser) (state, error) {
	st := state{}

	data, err := io.ReadAll(reader)
	if err != nil {
		return state{}, fmt.Errorf("could not read store state: %w", err)
	}

	if len(data) == 0 {
		// empty file
		return state{Version: "1"}, nil
	}

	err = json.Unmarshal(data, &st)
	if err != nil {
		return state{}, fmt.Errorf("could not parse JSON: %w", err)
	}

	return st, nil
}

// isNilAction reports whether a is nil, including the typed-nil case where a
// non-nil interface holds a nil pointer. A plain `a == nil` check is not
// sufficient because a typed nil (e.g. (*ActionPolicyChange)(nil)) stored in
// a fleetapi.Action interface is never equal to untyped nil. See
// https://go.dev/ref/spec#Type_switches for details.
func isNilAction(a fleetapi.Action) bool {
	return a == nil || reflect.ValueOf(a).IsNil()
}

// SetAction sets the current action. It accepts ActionPolicyChange or
// ActionUnenroll. Any other type will be silently discarded.
func (s *StateStore) SetAction(a fleetapi.Action) {
	s.mx.Lock()
	defer s.mx.Unlock()

	if isNilAction(a) {
		s.log.Debugf("trying to set an nil '%T' action, ignoring the action", a)
		return
	}

	switch v := a.(type) {
	// If any new action type is added, don't forget to update the method's
	// description.
	case *fleetapi.ActionPolicyChange, *fleetapi.ActionUnenroll:
		// Only persist the action if the action is different.
		if s.state.ActionSerializer.Action != nil &&
			s.state.ActionSerializer.Action.ID() == v.ID() {
			return
		}
		s.dirty = true
		s.state.ActionSerializer.Action = a
	default:
		s.log.Debugw("trying to set invalid action type on the state store, ignoring the action",
			"action.type", a.Type(),
			"action.id", a.ID())
	}
}

// ClearAction atomically persists the removal of the fleet action (the UNENROLL
// marker) and, on success, updates the in-memory state. It is used by the
// REVERT_UNENROLL handler to leave the awaiting-uninstall state. The retained
// uninstall context is kept: its signing key verifies actions until the policy
// Fleet re-sends restores the live protection key. On failure the in-memory
// state is left unchanged, so the agent keeps awaiting the uninstall and a
// redelivered REVERT_UNENROLL retries the whole transition.
func (s *StateStore) ClearAction() error {
	s.mx.Lock()
	defer s.mx.Unlock()

	// tmp is a shallow copy; safe because the write lock is held throughout.
	tmp := s.state
	tmp.ActionSerializer.Action = nil
	reader, err := jsonToReader(&tmp)
	if err != nil {
		return fmt.Errorf("could not marshal state: %w", err)
	}
	if err := s.store.Save(reader); err != nil {
		return err
	}

	s.state.ActionSerializer.Action = nil
	s.dirty = false
	return nil
}

// SetPendingAckAction stores an action that must be acknowledged after a
// restart. It accepts ActionRestart. Any other type is silently discarded.
func (s *StateStore) SetPendingAckAction(a fleetapi.Action) {
	s.mx.Lock()
	defer s.mx.Unlock()

	if a == nil || reflect.ValueOf(a).IsNil() {
		s.log.Debugf("trying to set a nil '%T' pending-ack action, ignoring the action", a)
		return
	}

	switch v := a.(type) {
	// If any new action type is added, don't forget to update the method's
	// description and Save.
	case *fleetapi.ActionRestart:
		if s.state.PendingAck.Action != nil &&
			s.state.PendingAck.Action.ID() == v.ID() {
			return
		}
		s.dirty = true
		s.state.PendingAck.Action = a
	default:
		s.log.Debugw("trying to set invalid pending-ack action type on the state store, ignoring the action",
			"action.type", a.Type(),
			"action.id", a.ID())
	}
}

// PendingAckAction returns the action that must be acknowledged after a
// restart, or nil if there is none. See SetPendingAckAction for the
// possible action types.
func (s *StateStore) PendingAckAction() fleetapi.Action {
	s.mx.RLock()
	defer s.mx.RUnlock()

	if s.state.PendingAck.Action == nil {
		return nil
	}

	return s.state.PendingAck.Action
}

// ClearPendingAckAction removes any stored pending-ack action.
func (s *StateStore) ClearPendingAckAction() {
	s.mx.Lock()
	defer s.mx.Unlock()

	if s.state.PendingAck.Action == nil {
		return
	}
	s.dirty = true
	s.state.PendingAck.Action = nil
}

// SetUninstallContext stores the security context captured when the agent is
// unenrolled as the first step of a remote uninstall, so the follow-up UNINSTALL
// action can still be signature-verified and gated after the empty unenroll
// policy has reset the live values, including across a restart. eligible is the
// uninstallable capability the agent advertised at unenroll time. See
// state.UninstallContext.
func (s *StateStore) SetUninstallContext(signatureValidationKey []byte, eligible bool) {
	s.mx.Lock()
	defer s.mx.Unlock()

	s.dirty = true
	s.state.UninstallContext = &uninstallContext{
		SignatureValidationKey: signatureValidationKey,
		Eligible:               eligible,
	}
}

// UninstallContext returns the security context captured at unenroll time. ok is
// false when no context has been stored. See SetUninstallContext.
func (s *StateStore) UninstallContext() (signatureValidationKey []byte, eligible bool, ok bool) {
	s.mx.RLock()
	defer s.mx.RUnlock()

	if s.state.UninstallContext == nil {
		return nil, false, false
	}
	return s.state.UninstallContext.SignatureValidationKey,
		s.state.UninstallContext.Eligible,
		true
}

// SetAckToken set ack token to the agent state
func (s *StateStore) SetAckToken(ackToken string) {
	s.mx.Lock()
	defer s.mx.Unlock()

	if s.state.AckToken == ackToken {
		return
	}
	s.dirty = true
	s.state.AckToken = ackToken
}

// SetQueue sets the action_queue to agent state
func (s *StateStore) SetQueue(q []fleetapi.ScheduledAction) {
	s.mx.Lock()
	defer s.mx.Unlock()
	s.state.Queue = q
	s.dirty = true
}

// Save saves the actions into the state store. If the action type is not
// supported or if any error happens, it returns a non-nil error.
func (s *StateStore) Save() (err error) {
	s.mx.Lock()
	defer s.mx.Unlock()

	defer func() {
		if err == nil {
			s.dirty = false
		}
	}()
	if !s.dirty {
		return nil
	}

	var reader io.Reader

	switch a := s.state.ActionSerializer.Action.(type) {
	case *fleetapi.ActionPolicyChange,
		*fleetapi.ActionUnenroll,
		nil:
		// ok
	default:
		return fmt.Errorf("incompatible type, expected ActionPolicyChange, "+
			"ActionUnenroll or nil, but received %T", a)
	}

	switch a := s.state.PendingAck.Action.(type) {
	case *fleetapi.ActionRestart,
		nil:
		// ok
	default:
		return fmt.Errorf("incompatible pending-ack type, expected "+
			"ActionRestart or nil, but received %T", a)
	}

	reader, err = jsonToReader(&s.state)
	if err != nil {
		return err
	}

	if err := s.store.Save(reader); err != nil {
		return err
	}
	s.log.Debugf("save state on disk : %+v", s.state)
	return nil
}

// Queue returns a copy of the queue
func (s *StateStore) Queue() []fleetapi.ScheduledAction {
	s.mx.RLock()
	defer s.mx.RUnlock()
	q := make([]fleetapi.ScheduledAction, len(s.state.Queue))
	copy(q, s.state.Queue)
	return q
}

// SaveAction atomically persists the action to disk and, on success, updates
// the in-memory state. Concurrent reads always observe either the old or the
// new action — never a partially committed state.
func (s *StateStore) SaveAction(a fleetapi.Action) error {
	if isNilAction(a) {
		return fmt.Errorf("cannot save nil action")
	}
	switch a.(type) {
	case *fleetapi.ActionPolicyChange, *fleetapi.ActionUnenroll:
		// ok
	default:
		return fmt.Errorf("incompatible action type %T, expected ActionPolicyChange or ActionUnenroll", a)
	}

	s.mx.Lock()
	defer s.mx.Unlock()

	// tmp is a shallow copy; safe because the write lock is held throughout.
	tmp := s.state
	tmp.ActionSerializer.Action = a
	reader, err := jsonToReader(&tmp)
	if err != nil {
		return fmt.Errorf("could not marshal state: %w", err)
	}
	if err := s.store.Save(reader); err != nil {
		return err
	}

	s.state.ActionSerializer.Action = a
	s.dirty = false
	return nil
}

// Action the action to execute. See SetAction for the possible action types.
func (s *StateStore) Action() fleetapi.Action {
	s.mx.RLock()
	defer s.mx.RUnlock()

	if s.state.ActionSerializer.Action == nil {
		return nil
	}

	return s.state.ActionSerializer.Action
}

// AckToken return the agent state persisted ack_token
func (s *StateStore) AckToken() string {
	s.mx.RLock()
	defer s.mx.RUnlock()
	return s.state.AckToken
}

func (as *actionSerializer) MarshalJSON() ([]byte, error) {
	return json.Marshal(as.Action)
}

func (as *actionSerializer) UnmarshalJSON(data []byte) error {
	var typeUnmarshaler struct {
		Type string `json:"type,omitempty" yaml:"type,omitempty"`
	}
	err := json.Unmarshal(data, &typeUnmarshaler)
	if err != nil {
		return err
	}

	as.Action = fleetapi.NewAction(typeUnmarshaler.Type)
	err = json.Unmarshal(data, &as.Action)
	if err != nil {
		return err
	}

	return nil
}

func (aq *actionQueue) UnmarshalJSON(data []byte) error {
	actions := fleetapi.Actions{}
	err := json.Unmarshal(data, &actions)
	if err != nil {
		return fmt.Errorf("actionQueue failed to unmarshal: %w", err)
	}

	var scheduledActions []fleetapi.ScheduledAction
	for _, a := range actions {
		sa, ok := a.(fleetapi.ScheduledAction)
		if !ok {
			return fmt.Errorf("actionQueue: action %s isn't a ScheduledAction, "+
				"cannot unmarshal it to actionQueue", a.Type())
		}
		scheduledActions = append(scheduledActions, sa)
	}

	*aq = scheduledActions
	return nil
}

func jsonToReader(in interface{}) (io.Reader, error) {
	data, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("could not marshal to JSON: %w", err)
	}
	return bytes.NewReader(data), nil
}
