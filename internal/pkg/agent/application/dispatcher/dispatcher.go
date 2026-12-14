// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package dispatcher

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.elastic.co/apm/v2"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/actions"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
)

type actionHandlers map[reflect.Type]actions.Handler

type priorityQueue interface {
	Add(fleetapi.ScheduledAction, int64)
	DequeueActions() []fleetapi.ScheduledAction
	Actions() []fleetapi.ScheduledAction
	CancelType(string) int
	Save() error
}

// Dispatcher processes actions coming from fleet api.
type Dispatcher interface {
	Dispatch(context.Context, details.Observer, acker.Acker, ...fleetapi.Action)
	Errors() <-chan error
}

// ActionDispatcher processes actions coming from fleet using registered set of handlers.
type ActionDispatcher struct {
	log      *logger.Logger
	handlers actionHandlers
	def      actions.Handler
	queue    priorityQueue
	rt       *retryConfig
	errCh    chan error
	topPath  string
	// lastUpgradeDetails holds the last upgrade details set by the ActionDispatcher
	lastUpgradeDetails *details.Details
	// lastUpgradeDetailsIsSet is necessary to differentiate if lastUpgradeDetails is set to nil or is never set
	lastUpgradeDetailsIsSet bool
	// uninstallPendingObserver, when set, is notified after each dispatch with the
	// UNINSTALL action currently pending in the queue, waiting out its start_time
	// (or nil when none is pending), so the coordinator can surface an "Uninstall
	// pending" state that is visible in Fleet.
	uninstallPendingObserver func(pending *fleetapi.ActionUninstall)
	// verifyUninstallSignature, when set, verifies an UNINSTALL action's signature
	// on receipt. An action that fails verification is not scheduled, so it is
	// dispatched (and rejected by the handler) immediately rather than waiting out
	// its start_time in the queue.
	verifyUninstallSignature func(action *fleetapi.ActionUninstall) error
	// wasUnenrolled, when set, reports whether the agent has been unenrolled and
	// is therefore awaiting a remote uninstall. The agent is the authoritative
	// source of its own state, so the dispatcher (not Fleet Server) enforces the
	// remote-uninstall action policy: see gateUninstallActions.
	wasUnenrolled func() bool
	// remoteUninstallEnabled, when set, reports whether the Fleet remote UNINSTALL
	// capability is enabled for this agent (it can be disabled per-agent from Fleet
	// via agent.features.remote_uninstall.enabled: false). When it is disabled the
	// dispatcher rejects UNINSTALL actions: see gateUninstallActions.
	remoteUninstallEnabled func() bool
}

// SetUninstallPendingObserver registers a callback that is notified, after every
// dispatch cycle, of the UNINSTALL action pending in the queue (or nil when none
// is pending). It is used to report an "Uninstall pending" state.
func (ad *ActionDispatcher) SetUninstallPendingObserver(fn func(pending *fleetapi.ActionUninstall)) {
	ad.uninstallPendingObserver = fn
}

// SetUninstallSignatureVerifier registers a callback used to verify an UNINSTALL
// action's signature on receipt, so an action with a missing or invalid signature
// is rejected immediately instead of waiting out its start_time in the queue.
func (ad *ActionDispatcher) SetUninstallSignatureVerifier(fn func(action *fleetapi.ActionUninstall) error) {
	ad.verifyUninstallSignature = fn
}

// SetWasUnenrolled registers a predicate reporting whether the agent has been
// unenrolled (and is therefore awaiting a remote uninstall). It gates which
// freshly received actions the dispatcher will act on; see gateUninstallActions.
func (ad *ActionDispatcher) SetWasUnenrolled(fn func() bool) {
	ad.wasUnenrolled = fn
}

// SetRemoteUninstallEnabled registers a predicate reporting whether the Fleet
// remote UNINSTALL capability is enabled for this agent. When it reports false
// the dispatcher rejects UNINSTALL actions; see gateUninstallActions.
func (ad *ActionDispatcher) SetRemoteUninstallEnabled(fn func() bool) {
	ad.remoteUninstallEnabled = fn
}

// New creates a new action dispatcher.
func New(log *logger.Logger, topPath string, def actions.Handler, queue priorityQueue) (*ActionDispatcher, error) {
	var err error
	if log == nil {
		log, err = logger.New("action_dispatcher", false)
		if err != nil {
			return nil, err
		}
	}

	if def == nil {
		return nil, errors.New("missing default handler")
	}

	return &ActionDispatcher{
		log:      log,
		handlers: make(actionHandlers),
		def:      def,
		queue:    queue,
		rt:       defaultRetryConfig(),
		errCh:    make(chan error),
		topPath:  topPath,
	}, nil
}

func (ad *ActionDispatcher) Errors() <-chan error {
	return ad.errCh
}

// Register registers a new handler for action.
func (ad *ActionDispatcher) Register(a fleetapi.Action, handler actions.Handler) error {
	k := ad.key(a)
	_, ok := ad.handlers[k]
	if ok {
		return fmt.Errorf("action with type %s is already registered", k)
	}
	ad.handlers[k] = handler
	return nil
}

// MustRegister registers a new handler for action.
// Panics if not successful.
func (ad *ActionDispatcher) MustRegister(a fleetapi.Action, handler actions.Handler) {
	err := ad.Register(a, handler)
	if err != nil {
		panic("could not register action, error: " + err.Error())
	}
}

func (ad *ActionDispatcher) key(a fleetapi.Action) reflect.Type {
	return reflect.TypeOf(a)
}

// Dispatch dispatches an action using pre-registered set of handlers.
// Dispatch will handle action queue operations, and retries.
// Any action that implements the ScheduledAction interface may be added/removed from the queue based on StartTime.
// Any action that implements the RetryableAction interface will be rescheduled if the handler returns an error.
//
// The actions are processed in parts that each end with a REVERT_UNENROLL, so
// the actions received after a revert are gated, scheduled and queued only
// once the revert has run, and the revert cannot cancel or enable them. Due
// queued actions are dequeued only in the last part, so they still run after
// every received action and after every CANCEL in the batch.
func (ad *ActionDispatcher) Dispatch(ctx context.Context, detailsSetter details.Observer, acker acker.Acker, actions ...fleetapi.Action) {
	var err error
	span, ctx := apm.StartSpan(ctx, "dispatch", "app.internal")
	defer func() {
		apm.CaptureError(ctx, err).Send()
		span.End()
	}()

	dispatched := false
	var reportedErr error
	parts := splitAfterRevertUnenroll(actions)
	for i, part := range parts {
		partDispatched, partErr, ctxErr := ad.dispatchPart(ctx, detailsSetter, acker, part, i == len(parts)-1)
		if ctxErr != nil {
			err = ctxErr
			ad.errCh <- ctxErr
			return
		}
		if partDispatched {
			dispatched = true
			if partErr != nil {
				reportedErr = partErr
			}
		}
	}
	err = reportedErr

	if dispatched {
		ad.errCh <- reportedErr
	}
}

// splitAfterRevertUnenroll splits actions into parts that each end with a
// REVERT_UNENROLL, followed by the actions after the last one. It returns a
// single empty part when there are no actions, so queued actions still run.
func splitAfterRevertUnenroll(actions []fleetapi.Action) [][]fleetapi.Action {
	var parts [][]fleetapi.Action
	start := 0
	for i, a := range actions {
		if a.Type() == fleetapi.ActionTypeRevertUnenroll {
			parts = append(parts, actions[start:i+1])
			start = i + 1
		}
	}
	if start < len(actions) || len(parts) == 0 {
		parts = append(parts, actions[start:])
	}
	return parts
}

// dispatchPart handles one part of a Dispatch call, dequeuing the due queued
// actions only when dequeue is set. It reports whether any action was
// dispatched, the error to report for them, and the context error that aborted
// the dispatch, if any.
func (ad *ActionDispatcher) dispatchPart(ctx context.Context, detailsSetter details.Observer, acker acker.Acker, actions []fleetapi.Action, dequeue bool) (bool, error, error) {
	now := time.Now().UTC()

	upgradeDetailsNeedUpdate := false

	// Enforce the remote-uninstall action policy from the agent side (the agent
	// is the authoritative source of its own state): reject a freshly received
	// UNINSTALL unless the agent has been unenrolled, and while the agent is
	// awaiting an uninstall reject any action other than
	// UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS/UNENROLL.
	actions = ad.gateUninstallActions(ctx, actions, acker)

	// remove duplicate upgrade actions from fleetgateway actions and remove all upgrade actions in the queue
	actions = ad.compactAndRemoveQueuedUpgrades(actions, &upgradeDetailsNeedUpdate)

	// perform the receipt-time handling of freshly received UNINSTALL actions:
	// drop duplicates, verify their signature, and reject an already-expired
	// action. The start_time is otherwise honored like any scheduled action and
	// the action is moved into the (cancellable, persisted) queue below by
	// queueScheduledActions.
	actions = ad.scheduleUninstallActions(now, actions)

	// add any scheduled actions to the queue (we don't check the start time here, as we will check it later)
	// and remove them from the passed actions
	actions = ad.queueScheduledActions(actions, &upgradeDetailsNeedUpdate)

	// dispatch any cancel actions now as they may remove items from the queue
	actions = ad.dispatchCancelActions(ctx, actions, &upgradeDetailsNeedUpdate, acker)

	// gather queued actions that need to be dispatched and separate expired actions
	if dequeue {
		actions = ad.mergeWithQueuedActions(now, actions, &upgradeDetailsNeedUpdate)
	}

	if upgradeDetailsNeedUpdate {
		upgradeDetailsNeedUpdate = false
		ad.updateUpgradeDetails(now, detailsSetter)
	}

	if err := ad.queue.Save(); err != nil {
		ad.log.Errorf("failed to persist action_queue: %v", err)
	}

	// Surface (or clear) the "Uninstall pending" state based on what remains queued
	// after the due actions have been dequeued above. Runs every cycle, including
	// when there are no actions to dispatch, so cancel/expiry/restart stay in sync.
	ad.reportUninstallPending()

	if len(actions) == 0 {
		ad.log.Debug("No action to dispatch")
		return false, nil, nil
	}

	ad.log.Debugf(
		"Dispatch %d actions of types: %s",
		len(actions),
		strings.Join(detectTypes(actions), ", "),
	)

	var reportedErr error
	reverted := false
	for _, action := range actions {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}

		// Dequeued actions follow the received ones, and a part ends with its
		// received REVERT_UNENROLL, so an UNINSTALL dispatched after a revert was
		// dequeued from the queue and belongs to the reverted unenroll. The
		// handler cancels the ones still queued; discard the dequeued ones too, so
		// a later UNENROLL cannot make them eligible again.
		if reverted && action.Type() == fleetapi.ActionTypeUninstall {
			ad.log.Infof("discarding uninstall action %s: the unenroll it belongs to was reverted", action.ID())
			continue
		}

		// Re-check uninstall eligibility immediately before dispatching, using the
		// agent's current state. An earlier action in this batch may have changed it
		// (an UNENROLL earlier in the batch puts the agent into the awaiting-uninstall
		// state), and an action dequeued from the persisted queue may have become
		// ineligible since it was queued in an earlier check-in. The receipt-time gate
		// at the top of dispatchPart cannot observe these transitions because it runs
		// before any handler. On rejection the failure is acked (committed below) and
		// the action is not dispatched.
		if rejectErr := ad.uninstallGateError(action); rejectErr != nil {
			ad.log.Warnf("rejecting action id %q of type %q before dispatch: %v", action.ID(), action.Type(), rejectErr)
			markActionError(action, rejectErr)
			if ackErr := acker.Ack(ctx, action); ackErr != nil {
				ad.log.Errorf("failed to ack rejected action id %q: %v", action.ID(), ackErr)
			}
			continue
		}

		awaitingUninstall := action.Type() == fleetapi.ActionTypeRevertUnenroll && ad.wasUnenrolled != nil && ad.wasUnenrolled()
		if err := ad.dispatchAction(ctx, action, acker); err != nil {
			rAction, ok := action.(fleetapi.RetryableAction)
			if ok && !errors.Is(err, fleetapi.ErrNotRetryable) {
				rAction.SetError(err) // set the retryable action error to what the dispatcher returned
				ad.scheduleRetry(ctx, rAction, acker, &upgradeDetailsNeedUpdate)
				continue
			}
			ad.log.Errorf("Failed to dispatch action id %q of type %q, error: %+v", action.ID(), action.Type(), err)
			reportedErr = err
			continue
		}
		if awaitingUninstall && !ad.wasUnenrolled() {
			reverted = true
		}
		ad.log.Debugf("Successfully dispatched action: '%+v'", action)
	}

	if err := acker.Commit(ctx); err != nil {
		reportedErr = err
	}

	if upgradeDetailsNeedUpdate {
		ad.updateUpgradeDetails(now, detailsSetter)
	}

	return true, reportedErr, nil
}

func (ad *ActionDispatcher) dispatchAction(ctx context.Context, a fleetapi.Action, acker acker.Acker) error {
	handler, found := ad.handlers[ad.key(a)]
	if !found {
		return ad.def.Handle(ctx, a, acker)
	}

	return handler.Handle(ctx, a, acker)
}

var (
	// errUninstallRequiresUnenroll is recorded on an UNINSTALL received by an
	// agent that has not been unenrolled first.
	errUninstallRequiresUnenroll = errors.New("UNINSTALL rejected: the agent must be unenrolled before it can be uninstalled")
	// errActionWhileAwaitingUninstall is recorded on a disallowed action received
	// while the agent is awaiting a remote uninstall.
	errActionWhileAwaitingUninstall = errors.New("action rejected: the unenrolled agent only accepts UNINSTALL, CANCEL, REQUEST_DIAGNOSTICS, REVERT_UNENROLL and a repeated UNENROLL while awaiting uninstall")
	// errUninstallDisabled is recorded on an UNINSTALL received while the remote
	// uninstall capability is disabled for the agent (via the policy feature flag).
	errUninstallDisabled = errors.New("UNINSTALL rejected: the remote uninstall capability is disabled for this agent")
)

// gateUninstallActions enforces, from the agent side, which freshly received
// actions are valid given the agent's unenroll state:
//
//   - an UNINSTALL is rejected when the remote uninstall capability is disabled
//     for this agent (agent.features.remote_uninstall.enabled: false), regardless
//     of the unenroll state;
//   - while the agent is awaiting a remote uninstall (it has been unenrolled) it
//     only accepts UNINSTALL, its CANCEL, REQUEST_DIAGNOSTICS, REVERT_UNENROLL
//     (which returns it to normal operation), and a redelivered UNENROLL (see
//     isAllowedWhileAwaitingUninstall); every other action is rejected;
//   - otherwise an UNINSTALL is rejected because the agent must be unenrolled
//     first.
//
// Rejected actions are acknowledged to Fleet with the failure (so the operator
// sees why) and dropped from the returned slice. The agent persists its
// unenroll state (state store), so this remains correct across check-ins and is
// robust to a lost unenroll ack, unlike a decision made from Fleet Server's
// (possibly stale) view of the agent.
func (ad *ActionDispatcher) gateUninstallActions(ctx context.Context, actions []fleetapi.Action, acker acker.Acker) []fleetapi.Action {
	// Without the unenroll-state predicate (e.g. not wired) the dispatcher does
	// not gate; the agent's state cannot be determined so no action is rejected.
	if ad.wasUnenrolled == nil {
		return actions
	}

	kept := make([]fleetapi.Action, 0, len(actions))
	rejected := false
	for _, a := range actions {
		rejectErr := ad.uninstallGateError(a)
		if rejectErr == nil {
			kept = append(kept, a)
			continue
		}

		ad.log.Warnf("rejecting action id %q of type %q: %v", a.ID(), a.Type(), rejectErr)
		markActionError(a, rejectErr)
		if err := acker.Ack(ctx, a); err != nil {
			ad.log.Errorf("failed to ack rejected action id %q: %v", a.ID(), err)
		}
		rejected = true
	}

	if rejected {
		// Flush the rejection acks now: when no actions remain the normal dispatch
		// path returns early and would otherwise skip the commit.
		if err := acker.Commit(ctx); err != nil {
			ad.log.Errorf("failed to commit rejected action acks: %v", err)
		}
	}

	return kept
}

// uninstallGateError returns the reason an action must be rejected under the
// agent-enforced remote-uninstall policy given the agent's current state, or nil
// when the action may proceed. It reads the agent's state (wasUnenrolled,
// remoteUninstallEnabled) on every call, so it reflects state changes made by an
// earlier action in the same dispatch batch. It returns nil when the
// unenroll-state predicate is not wired (the agent's state cannot be determined).
func (ad *ActionDispatcher) uninstallGateError(a fleetapi.Action) error {
	if ad.wasUnenrolled == nil {
		return nil
	}
	awaitingUninstall := ad.wasUnenrolled()
	// The remote uninstall capability can be disabled per-agent from Fleet. When
	// it is, the agent must not honor an UNINSTALL even if one is delivered: Fleet
	// should not send one (the agent stops advertising uninstallable), but the
	// agent is the authoritative enforcer of its own policy.
	remoteUninstallDisabled := ad.remoteUninstallEnabled != nil && !ad.remoteUninstallEnabled()
	switch {
	case a.Type() == fleetapi.ActionTypeUninstall && remoteUninstallDisabled:
		return errUninstallDisabled
	case awaitingUninstall && !isAllowedWhileAwaitingUninstall(a.Type()):
		return errActionWhileAwaitingUninstall
	case !awaitingUninstall && a.Type() == fleetapi.ActionTypeUninstall:
		return errUninstallRequiresUnenroll
	}
	return nil
}

// isAllowedWhileAwaitingUninstall reports whether an action type may be acted on
// by an unenrolled agent that is awaiting a remote uninstall. The UNINSTALL
// itself, its CANCEL, and REQUEST_DIAGNOSTICS are allowed.
//
// REVERT_UNENROLL is allowed because it is the action that returns the agent to
// normal operation: it clears the awaiting-uninstall state so the agent applies
// the policy Fleet re-sends.
//
// A redelivered UNENROLL is also allowed so the agent can recover from a crash
// between persisting the awaiting-uninstall marker and completing the unenroll
// (stopping components and publishing the empty policy). Fleet keeps resending
// the UNENROLL until it is acked; re-running the handler is idempotent (it
// re-persists the same marker and re-publishes the empty policy), so letting it
// through finishes the unenroll rather than rejecting it as "already unenrolled".
//
// POLICY_CHANGE is rejected: a bare policy change is not a reliable signal of an
// operator's intent to re-enroll (a stray or buggy policy change could otherwise
// silently take the agent out of the awaiting-uninstall state and abort a pending
// uninstall), so reverting the unenroll uses the explicit REVERT_UNENROLL action
// instead. An agent awaiting a remote uninstall otherwise leaves that state only
// when it is uninstalled or the uninstall is cancelled.
func isAllowedWhileAwaitingUninstall(actionType string) bool {
	switch actionType {
	case fleetapi.ActionTypeUninstall, fleetapi.ActionTypeCancel,
		fleetapi.ActionTypeDiagnostics, fleetapi.ActionTypeUnenroll,
		fleetapi.ActionTypeRevertUnenroll:
		return true
	default:
		return false
	}
}

// markActionError records err on the action when its type carries an error
// field, so the failure is reported to Fleet in the ack. Action types without
// such a field are still acknowledged (so Fleet stops redelivering them) but
// without a recorded error.
func markActionError(a fleetapi.Action, err error) {
	switch act := a.(type) {
	case *fleetapi.ActionUpgrade:
		act.SetError(err)
	case *fleetapi.ActionRestart:
		act.Err = err
	case *fleetapi.ActionUninstall:
		act.Err = err
	case *fleetapi.ActionPolicyChange:
		act.Err = err
	case *fleetapi.ActionPolicyReassign:
		act.Err = err
	case *fleetapi.ActionSettings:
		act.Err = err
	case *fleetapi.ActionMigrate:
		act.Err = err
	case *fleetapi.ActionPrivilegeLevelChange:
		act.Err = err
	case *fleetapi.ActionApp:
		// Input actions (e.g. osquery, response actions) carry the error as a
		// string. Record it so a rejected input action is acked as failed rather
		// than silently acked as successful even though it never ran.
		act.Error = err.Error()
	}
}

func detectTypes(actions []fleetapi.Action) []string {
	str := make([]string, len(actions))
	for idx, action := range actions {
		str[idx] = reflect.TypeOf(action).String()
	}
	return str
}

// scheduleUninstallActions performs the receipt-time handling of freshly received
// UNINSTALL actions before they are queued or dispatched.
//
// An UNINSTALL is a regular scheduled action: its Fleet-provided start_time is
// honored as-is. An action with a future start_time is moved into the cancellable,
// persisted queue by queueScheduledActions (giving operators a window to cancel
// it); one without a start_time is dispatched immediately. Accidental uninstalls
// are prevented by the two-step flow — the agent only acts on an UNINSTALL after
// it has been unenrolled — rather than by any timing constraint.
//
// It returns the actions to continue processing with and:
//   - drops an UNINSTALL whose id is already pending in the queue (a Fleet
//     redelivery, e.g. after a restart restored the original) so we never spawn
//     more than one uninstaller for the same action;
//   - verifies the signature on receipt so a missing/invalid signature is rejected
//     immediately and a tampered action is never scheduled;
//   - rejects an action that is already expired (or has a malformed expiration) on
//     receipt so it is fail-acked rather than executed. This honors the standard
//     action expiration and covers the immediate (no start_time) case, which
//     bypasses the queue's expiration check; a queued action that expires before it
//     is due is still fail-acked by mergeWithQueuedActions.
func (ad *ActionDispatcher) scheduleUninstallActions(now time.Time, input []fleetapi.Action) []fleetapi.Action {
	actions := make([]fleetapi.Action, 0, len(input))
	for _, action := range input {
		ua, ok := action.(*fleetapi.ActionUninstall)
		if !ok {
			actions = append(actions, action)
			continue
		}

		// Deduplicate against the queue: if an uninstall with this id is already
		// pending (restored from the persisted queue on restart and redelivered by
		// Fleet), drop the duplicate so we do not spawn multiple uninstallers.
		if ad.queueContainsActionID(ua.ID()) {
			ad.log.Debugf("uninstall action %s is already pending in the queue, dropping duplicate", ua.ID())
			continue
		}

		actions = append(actions, action)

		// Verify the signature on receipt so a missing/invalid signature is rejected
		// immediately and a tampered action is never scheduled. On failure clear the
		// start_time so the action is not queued but dispatched immediately, where the
		// handler rejects it (the error is not acked, so a tampered action is never
		// acknowledged).
		if ad.verifyUninstallSignature != nil {
			if err := ad.verifyUninstallSignature(ua); err != nil {
				ad.log.Warnf("uninstall action %s failed signature verification on receipt, not scheduling: %v", ua.ID(), err)
				ua.ActionStartTime = ""
				continue
			}
		}

		// Reject an already-expired action (or one with a malformed expiration) so
		// the handler fail-acks it instead of executing it. Clearing the start_time
		// dispatches it immediately to the handler, whose action.Err branch
		// acknowledges the failure. A still-valid expiration is left to the queue:
		// mergeWithQueuedActions fail-acks a queued uninstall that expires before it
		// becomes due.
		exp, err := ua.Expiration()
		switch {
		case errors.Is(err, fleetapi.ErrNoExpiration):
			// never expires; nothing to check
		case err != nil:
			ua.Err = fmt.Errorf("uninstall action has an invalid expiration: %w", err)
		case now.After(exp):
			ua.Err = fmt.Errorf("uninstall action already expired at %s", ua.ActionExpiration)
		}
		if ua.Err != nil {
			ua.ActionStartTime = ""
			ad.log.Warnf("uninstall action %s rejected on receipt: %v", ua.ID(), ua.Err)
		}
	}
	return actions
}

// queueContainsActionID reports whether an action with the given id is already in
// the scheduled-action queue.
func (ad *ActionDispatcher) queueContainsActionID(id string) bool {
	for _, a := range ad.queue.Actions() {
		if a.ID() == id {
			return true
		}
	}
	return false
}

// reportUninstallPending notifies the registered observer of the UNINSTALL action
// currently pending in the queue (waiting out its start_time), or nil when none
// is pending.
func (ad *ActionDispatcher) reportUninstallPending() {
	if ad.uninstallPendingObserver == nil {
		return
	}
	var pending *fleetapi.ActionUninstall
	for _, action := range ad.queue.Actions() {
		if ua, ok := action.(*fleetapi.ActionUninstall); ok {
			pending = ua
			break
		}
	}
	ad.uninstallPendingObserver(pending)
}

// queueScheduledActions will add any action in actions with a valid start time to the queue and return the rest.
// start time to current time comparisons are purposefully not made in case of cancel actions. If upgrade actions
// are added to the queue, upgradeDetailsNeedUpdate will be set to true.
func (ad *ActionDispatcher) queueScheduledActions(input []fleetapi.Action, upgradeDetailsNeedUpdate *bool) []fleetapi.Action {
	actions := make([]fleetapi.Action, 0, len(input))
	for _, action := range input {
		sAction, ok := action.(fleetapi.ScheduledAction)
		if !ok {
			// not a scheduled action
			actions = append(actions, action)
			continue
		}

		_, isUpgradeAction := sAction.(*fleetapi.ActionUpgrade)
		_, isRevertUnenrollAction := sAction.(*fleetapi.ActionRevertUnenroll)

		start, err := sAction.StartTime()
		if err != nil {
			if !isUpgradeAction && !isRevertUnenrollAction {
				// upgrade actions can be both scheduled and immediate actions, so
				// they can appear without a start time; a REVERT_UNENROLL only gets
				// a start time when it is retried
				ad.log.Warnf("Skipping addition to action-queue, issue gathering start time from action id %s: %v", sAction.ID(), err)
			}

			actions = append(actions, action)
			continue
		}

		ad.log.Debugf("Adding action id: %s to queue.", sAction.ID())
		ad.queue.Add(sAction, start.Unix())

		if isUpgradeAction {
			// there is an upgrade action added to the queue so we need to update the upgrade details
			*upgradeDetailsNeedUpdate = true
		}
	}
	return actions
}

// dispatchCancelActions will separate and dispatch any cancel actions from the actions list and return the rest of the list.
// cancel actions are dispatched separately as they may remove items from the queue. If cancel actions remove upgrade actions
// from the queue, upgradeDetailsNeedUpdate will be set to true.
func (ad *ActionDispatcher) dispatchCancelActions(ctx context.Context, actions []fleetapi.Action, upgradeDetailsNeedUpdate *bool, acker acker.Acker) []fleetapi.Action {
	queuedUpgradeActions := maps.Collect(func(yield func(K string, V struct{}) bool) {
		for _, action := range ad.queue.Actions() {
			if _, ok := action.(*fleetapi.ActionUpgrade); !ok {
				continue
			}

			if !yield(action.ID(), struct{}{}) {
				return
			}
		}
	})

	for i := len(actions) - 1; i >= 0; i-- {
		action := actions[i]

		cancelAction, ok := action.(*fleetapi.ActionCancel)
		if !ok {
			continue
		}

		actions = append(actions[:i], actions[i+1:]...)
		if err := ad.dispatchAction(ctx, action, acker); err != nil {
			ad.log.Errorf("Unable to dispatch cancel action id %s: %v", action.ID(), err)
		}

		if _, exists := queuedUpgradeActions[cancelAction.Data.TargetID]; exists {
			*upgradeDetailsNeedUpdate = true
		}
	}
	return actions
}

// mergeWithQueuedActions will dequeue actions from the action queue, excluding those that have already expired, and merge
// them with the passed actions. If upgrade actions are found to inside the dispatchable action, upgradeDetailsNeedUpdate
// will be set to false, otherwise if upgrade actions are found to be expired, upgradeDetailsNeedUpdate will be set to true.
func (ad *ActionDispatcher) mergeWithQueuedActions(ts time.Time, actions []fleetapi.Action, upgradeDetailsNeedUpdate *bool) []fleetapi.Action {
	var expired []fleetapi.ScheduledAction
	var expiredUpgradeActions []fleetapi.ScheduledAction
	dequeuedActions := ad.queue.DequeueActions()

	for _, action := range dequeuedActions {
		exp, err := action.Expiration()
		if err != nil {
			if !errors.Is(err, fleetapi.ErrNoExpiration) {
				// this is not a non-expiring scheduled action, e.g. there is a malformed expiration time set
				ad.log.Warnf("failed to get expiration time for scheduled action [id = %s]: %v", action.ID(), err)
				continue
			}
			// this is a non-expiring scheduled action
			actions = append(actions, action)
			continue
		}
		if ts.After(exp) {
			if action.Type() == fleetapi.ActionTypeUpgrade {
				// this is an expired upgrade action thus we need to recalculate the upgrade details
				*upgradeDetailsNeedUpdate = true
				expiredUpgradeActions = append(expiredUpgradeActions, action)
			} else if ua, ok := action.(*fleetapi.ActionUninstall); ok {
				// An UNINSTALL that was valid when queued but expired before its
				// start_time arrived (for example the host was stopped, or it sat
				// between dispatcher flushes) is terminal: Fleet needs the result, so
				// it must not be silently dropped. Route it to its handler with the
				// error set so the handler acknowledges the failure without executing
				// the uninstall (see the action.Err branch in the UNINSTALL handler).
				ua.Err = fmt.Errorf("uninstall action expired at %s before it could run", ua.ActionExpiration)
				ad.log.Warnf("queued uninstall action %s expired before running; acknowledging the failure", ua.ID())
				actions = append(actions, action)
			} else if action.Type() == fleetapi.ActionTypeRevertUnenroll {
				// A REVERT_UNENROLL queued for a retry that expired meanwhile is
				// routed to its handler, which acknowledges the expiry so Fleet
				// learns the revert was not applied.
				actions = append(actions, action)
			} else {
				expired = append(expired, action)
			}

			continue
		}
		actions = append(actions, action)
	}

	ad.log.Debugf("Gathered %d actions from queue, %d non-upgrade actions expired, %d upgrade actions expired",
		len(dequeuedActions), len(expired), len(expiredUpgradeActions))
	ad.log.Debugf("Expired non-upgrade actions: %v", expired)
	ad.log.Debugf("Expired upgrade actions (won't be removed from the queue): %v", expiredUpgradeActions)

	// Put expired upgrade actions back onto the queue to persist them across restarts.
	// These are handled the same as non-expired upgrade scheduled actions and are only removed when:
	// 1) a cancel action is received (look at dispatchCancelActions func) or
	// 2) a newer upgrade action (scheduled or not) removes them. (look at compactAndRemoveQueuedUpgrades func)
	for _, expiredUpgradeAction := range expiredUpgradeActions {
		startTime, err := expiredUpgradeAction.StartTime()
		if err != nil {
			// at this point expired upgrade action must have a valid start time set
			ad.log.Warnf("failed to get start time of expired upgrade action [%s]: %v", expiredUpgradeAction.ID(), err)
			continue
		}
		ad.queue.Add(expiredUpgradeAction, startTime.Unix())
	}

	// if an upgrade action is included in the immediate dispatchable actions
	// mark upgradeDetailsNeedUpdate as true
	if slices.ContainsFunc(actions, func(action fleetapi.Action) bool {
		return action.Type() == fleetapi.ActionTypeUpgrade
	}) {
		*upgradeDetailsNeedUpdate = true
	}

	return actions
}

// compactAndRemoveQueuedUpgrades deduplicates *upgrade* actions from the given fleetgateway actions by keeping only the
// first encountered upgrade in input order (dropping any subsequent upgrades from the returned slice). If an upgrade
// action is found, it also removes any queued upgrade actions from the queue. When queued upgrade actions are removed,
// upgradeDetailsNeedUpdate is set to true.
func (ad *ActionDispatcher) compactAndRemoveQueuedUpgrades(input []fleetapi.Action, upgradeDetailsNeedUpdate *bool) []fleetapi.Action {
	var actions []fleetapi.Action
	var upgradeAction fleetapi.Action
	for _, action := range input {
		if action.Type() == fleetapi.ActionTypeUpgrade {
			if upgradeAction == nil {
				upgradeAction = action
			} else {
				ad.log.Warnf("Found extra upgrade action in fleetgateway actions [id = %s]", action.ID())
				continue
			}
			if n := ad.queue.CancelType(fleetapi.ActionTypeUpgrade); n > 0 {
				ad.log.Debugw("New upgrade action retrieved from gateway, removing queued upgrade actions", "actions_found", n)
				// upgrade action(s) got removed from the queue so upgrade actions changed
				*upgradeDetailsNeedUpdate = true
			}
		}
		actions = append(actions, action)
	}

	return actions
}

// updateUpgradeDetails will construct the upgrade details based queue actions (assuming expired ones are still in the queue)
// and if ad.lastUpgradeDetails is different from the new upgrade details, it will update them.
func (ad *ActionDispatcher) updateUpgradeDetails(ts time.Time, detailsSetter details.Observer) {
	// no upgrade details from expired actions check the stored actions in the queue
	upgradeDetails := GetScheduledUpgradeDetails(ad.log, ad.queue.Actions(), ts)

	if ad.lastUpgradeDetailsIsSet && ad.lastUpgradeDetails.Equals(upgradeDetails) {
		// already the same details; do nothing
		return
	}
	ad.lastUpgradeDetailsIsSet = true
	ad.lastUpgradeDetails = upgradeDetails

	detailsSetter(upgradeDetails)
}

// scheduleRetry will schedule a retry for the passed action. Note that this adjusts the start time of the action
// but doesn't affect expiration time. If the action is scheduled to be retried and it is an upgrade action,
// upgradeDetailsNeedUpdate will be set to true.
func (ad *ActionDispatcher) scheduleRetry(ctx context.Context, action fleetapi.RetryableAction, acker acker.Acker, upgradeDetailsNeedUpdate *bool) {
	attempt := action.RetryAttempt()
	ad.log.Warnf("Re-scheduling action id %q of type %q, because it failed to dispatch with error: %+v", action.ID(), action.Type(), action.GetError())
	d, err := ad.rt.GetWait(attempt)
	if err != nil {
		ad.log.Errorf("No more retries for action id %s: %v", action.ID(), err)
		action.SetRetryAttempt(-1)
		if err := acker.Ack(ctx, action); err != nil {
			ad.log.Errorf("Unable to ack action failure (id %s) to fleet-server: %v", action.ID(), err)
			return
		}
		if err := acker.Commit(ctx); err != nil {
			ad.log.Errorf("Unable to commit action failure (id %s) to fleet-server: %v", action.ID(), err)
		}
		return
	}
	attempt = attempt + 1
	startTime := time.Now().UTC().Add(d)
	action.SetRetryAttempt(attempt)
	action.SetStartTime(startTime)
	ad.log.Debugf("Adding action id: %s to queue.", action.ID())
	ad.queue.Add(action, startTime.Unix())
	err = ad.queue.Save()
	if err != nil {
		ad.log.Errorf("retry action id %s attempt %d failed to persist action_queue: %v", action.ID(), attempt, err)
	}

	if action.Type() == fleetapi.ActionTypeUpgrade {
		*upgradeDetailsNeedUpdate = true
	}

	// A REVERT_UNENROLL is acknowledged only with its final result: Fleet Server
	// keeps the first result recorded for an action, so acknowledging a failed
	// attempt would hide the outcome of a later retry.
	if action.Type() == fleetapi.ActionTypeRevertUnenroll {
		return
	}

	if err := acker.Ack(ctx, action); err != nil {
		ad.log.Errorf("Unable to ack action retry (id %s) to fleet-server: %v", action.ID(), err)
		return
	}
	if err := acker.Commit(ctx); err != nil {
		ad.log.Errorf("Unable to commit action retry (id %s) to fleet-server: %v", action.ID(), err)
	}
}

// GetScheduledUpgradeDetails returns the upgrade details of the next scheduled upgrade action, if any. It also adjusts
// accordingly the upgrade details if the action has expired.
func GetScheduledUpgradeDetails(log *logger.Logger, actions []fleetapi.ScheduledAction, ts time.Time) *details.Details {
	var nextUpgradeAction *fleetapi.ActionUpgrade
	var nextUpgradeStartTime time.Time
	var nextUpgradeExpirationTime time.Time

	for _, queuedAction := range actions {
		upgradeAction, ok := queuedAction.(*fleetapi.ActionUpgrade)
		if !ok {
			continue
		}

		// all queued upgrade actions must have a start time
		upgradeStartTime, err := upgradeAction.StartTime()
		if err != nil {
			log.Errorf("failed to get start time for scheduled upgrade action [id = %s]: %v", upgradeAction.ID(), err)
			continue
		}

		// not all scheduled upgrade actions have an expiration, e.g. a scheduled retried upgrade because it failed
		// does not have an expiration
		upgradeExpirationTime, err := upgradeAction.Expiration()
		if err != nil {
			if !errors.Is(err, fleetapi.ErrNoExpiration) {
				// this is not a non-expiring upgrade action
				log.Errorf("failed to get expiration time for scheduled upgrade action [id = %s]: %v", upgradeAction.ID(), err)
				continue
			}
			// this is a non-expiring upgrade action
		}

		if nextUpgradeAction == nil || !upgradeStartTime.After(nextUpgradeStartTime) {
			nextUpgradeAction = upgradeAction
			nextUpgradeStartTime = upgradeStartTime
			nextUpgradeExpirationTime = upgradeExpirationTime
		}
	}

	// If there is no scheduled upgrade, nothing to do.
	if nextUpgradeAction == nil {
		return nil
	}

	nextUpgradeActionID := nextUpgradeAction.ID()
	nextUpgradeActionVersion := nextUpgradeAction.Data.Version
	if !nextUpgradeExpirationTime.IsZero() && ts.After(nextUpgradeExpirationTime) {
		// upgrade has expired
		expiration := nextUpgradeAction.ActionExpiration
		upgradeDetails := details.NewDetails(nextUpgradeActionVersion, details.StateFailed, nextUpgradeActionID)
		upgradeDetails.Fail(fmt.Errorf("upgrade action %q expired on %s", nextUpgradeActionID, expiration))
		return upgradeDetails
	}

	upgradeDetails := details.NewDetails(
		nextUpgradeActionVersion,
		details.StateScheduled,
		nextUpgradeActionID)
	upgradeDetails.Metadata.ScheduledAt = &nextUpgradeStartTime
	// scheduled upgrade actions can have errors if retried
	if err := nextUpgradeAction.GetError(); err != nil {
		upgradeDetails.Metadata.ErrorMsg = fmt.Sprintf("A prior dispatch attempt failed with: %v", err)
	}
	return upgradeDetails
}
