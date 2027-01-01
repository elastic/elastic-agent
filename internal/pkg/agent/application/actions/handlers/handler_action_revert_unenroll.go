// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/protection"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

// revertUnenrollStateStore is the subset of the state store used by the
// RevertUnenroll handler.
type revertUnenrollStateStore interface {
	Action() fleetapi.Action
	ClearAction() error
}

// scheduledUninstallCanceller cancels scheduled actions of a given type from the
// persisted action queue.
type scheduledUninstallCanceller interface {
	CancelType(actionType string) int
	Save() error
}

// RevertUnenroll is a handler for the REVERT_UNENROLL action. It returns an
// agent that was unenrolled as the first step of a remote uninstall back to
// normal operation: it clears the awaiting-uninstall state so the agent stops
// gating actions and applies the policy Fleet re-sends. Receiving it when the
// agent is not awaiting a remote uninstall is a no-op, which also makes a
// repeated REVERT_UNENROLL idempotent.
type RevertUnenroll struct {
	log        *logger.Logger
	agentInfo  info.Agent
	stateStore revertUnenrollStateStore
	queue      scheduledUninstallCanceller

	// signatureValidationKeyFn returns the key used to verify the REVERT_UNENROLL
	// action signature. While the agent is awaiting a remote uninstall the live
	// protection key has been reset by the empty unenroll policy, so managed mode
	// provides the key captured at unenroll time.
	signatureValidationKeyFn func() []byte

	// revertedFn, when set, is called once the agent has left the
	// awaiting-uninstall state. See SetRevertedFn.
	revertedFn func()

	nowFn func() time.Time
}

// SetRevertedFn sets a function called once the agent has left the
// awaiting-uninstall state and the transition is persisted.
func (h *RevertUnenroll) SetRevertedFn(fn func()) {
	h.revertedFn = fn
}

// NewRevertUnenroll creates a new RevertUnenroll handler.
func NewRevertUnenroll(
	log *logger.Logger,
	agentInfo info.Agent,
	stateStore revertUnenrollStateStore,
	queue scheduledUninstallCanceller,
	signatureValidationKeyFn func() []byte,
) *RevertUnenroll {
	return &RevertUnenroll{
		log:                      log,
		agentInfo:                agentInfo,
		stateStore:               stateStore,
		queue:                    queue,
		signatureValidationKeyFn: signatureValidationKeyFn,
		nowFn:                    time.Now,
	}
}

// Handle handles the REVERT_UNENROLL action.
func (h *RevertUnenroll) Handle(ctx context.Context, a fleetapi.Action, ack acker.Acker) error {
	h.log.Debugf("handlerRevertUnenroll: action '%+v' received", a)
	action, ok := a.(*fleetapi.ActionRevertUnenroll)
	if !ok {
		return fmt.Errorf("invalid type, expected ActionRevertUnenroll and received %T", a)
	}

	// A retried action still carries the error of its previous attempt.
	action.Err = nil

	// Verify the signature before changing any state. When a signature validation
	// key is configured (tamper protection), the action must be signed and valid.
	// The error is returned (not acked) and marked as not retryable, so a tampered
	// action is never acknowledged.
	verified, err := protection.VerifyActionSignature(action, h.signatureValidationKeyFn(), h.agentInfo.AgentID())
	if err != nil {
		return fmt.Errorf("revert unenroll action %s rejected: signature verification failed: %w: %w", action.ActionID, fleetapi.ErrNotRetryable, err)
	}

	// For a signed action, only the expiration from the verified signed envelope
	// is trustworthy: the signature does not cover the action's outer JSON, so an
	// expired signed action could otherwise be replayed with its outer expiration
	// stripped or extended. When the action is unsigned (no key configured)
	// verified is nil and the outer expiration is used as-is.
	if verified != nil {
		action.ActionExpiration = verified.Expiration
	}

	// An expired action or one with an invalid expiration must not change state.
	// The failure is acked so Fleet learns the revert was not applied.
	exp, err := action.Expiration()
	switch {
	case err == nil:
		if h.nowFn().After(exp) {
			h.log.Warnf("revert unenroll action %s expired at %s, ignoring it", action.ActionID, exp)
			action.Err = fmt.Errorf("revert unenroll action expired at %s", exp)
			h.ackNow(ctx, ack, action)
			return nil
		}
	case errors.Is(err, fleetapi.ErrNoExpiration):
		// No expiration set; the action never expires.
	default:
		h.log.Warnf("revert unenroll action %s has an invalid expiration, ignoring it: %v", action.ActionID, err)
		action.Err = fmt.Errorf("revert unenroll action has an invalid expiration: %w", err)
		h.ackNow(ctx, ack, action)
		return nil
	}

	// Leave the awaiting-uninstall state. Clearing the UNENROLL marker flips
	// wasUnenrolled() to false, which re-opens the dispatcher to POLICY_CHANGE so
	// the policy Fleet re-sends reactivates the agent. The retained uninstall
	// context is kept: until the coordinator applies that policy, the live
	// protection key is still the one reset by the empty unenroll policy, so
	// managed mode verifies signed actions with the key captured at unenroll time.
	//
	// Any scheduled uninstall is cancelled, and the queue persisted, before the
	// marker is cleared: a stale UNINSTALL left in the persisted queue of an agent
	// that is no longer awaiting the uninstall would become eligible again after
	// a later UNENROLL. The queue is saved even when nothing was cancelled, so a
	// retry redoes a previously failed save. Until both writes succeed the error
	// is returned, the agent keeps awaiting the uninstall, and the dispatcher
	// retries the action: Fleet Server does not deliver it again.
	//
	// The revert applies only to the UNENROLL it first found, which is recorded
	// on the action and persisted with a queued retry. A retry that finds a later
	// UNENROLL is superseded and must not revert it.
	if cur := h.stateStore.Action(); cur != nil && cur.Type() == fleetapi.ActionTypeUnenroll {
		if action.TargetUnenrollID == "" {
			action.TargetUnenrollID = cur.ID()
		}
		if action.TargetUnenrollID != cur.ID() {
			h.log.Warnf("revert unenroll action %s targets unenroll action %s, but the agent is awaiting uninstall for unenroll action %s, ignoring it", action.ActionID, action.TargetUnenrollID, cur.ID())
			action.Err = fmt.Errorf("revert unenroll action superseded by unenroll action %s", cur.ID())
			h.ackNow(ctx, ack, action)
			return nil
		}
		if n := h.queue.CancelType(fleetapi.ActionTypeUninstall); n > 0 {
			h.log.Infof("revert unenroll action %s cancelled %d scheduled uninstall action(s)", action.ActionID, n)
		}
		if err := h.queue.Save(); err != nil {
			return fmt.Errorf("failed to persist action queue while processing revert unenroll action %s: %w", action.ActionID, err)
		}
		if err := h.stateStore.ClearAction(); err != nil {
			return fmt.Errorf("failed to persist state while processing revert unenroll action %s: %w", action.ActionID, err)
		}
		if h.revertedFn != nil {
			h.revertedFn()
		}
		h.log.Infof("revert unenroll action %s: agent left the awaiting-uninstall state and resumed normal operation", action.ActionID)
	} else {
		h.log.Debugf("revert unenroll action %s: agent is not awaiting a remote uninstall, nothing to clear", action.ActionID)
	}

	h.ackNow(ctx, ack, action)
	return nil
}

// ackNow acknowledges the action and commits immediately.
func (h *RevertUnenroll) ackNow(ctx context.Context, ack acker.Acker, action *fleetapi.ActionRevertUnenroll) {
	if err := ack.Ack(ctx, action); err != nil {
		h.log.Errorf("failed to acknowledge REVERT_UNENROLL action with id '%s'", action.ActionID)
	} else if err := ack.Commit(ctx); err != nil {
		h.log.Errorf("failed to commit acker after acknowledging action with id '%s'", action.ActionID)
	}
}
