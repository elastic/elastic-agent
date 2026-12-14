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
	"github.com/elastic/elastic-agent/pkg/features"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

// restartCoordinator is the subset of the coordinator used by the Restart handler.
type restartCoordinator interface {
	actionCoordinator
	// Restart re-executes the agent. The action is acknowledged on the next
	// startup, not here.
	Restart(ctx context.Context, action *fleetapi.ActionRestart) error
	// Protection returns the agent's tamper-protection configuration, including
	// the key used to verify signed actions.
	Protection() protection.Config
}

// restartStateStore is the subset of the state store used by the Restart handler.
type restartStateStore interface {
	SetPendingAckAction(fleetapi.Action)
	ClearPendingAckAction()
	Save() error
}

// Restart is a handler for the RESTART action. It persists the action, re-execs
// the agent (reusing the upgrade restart machinery) and does NOT acknowledge the
// action here. The acknowledgement happens on the next startup, once the restart
// has actually completed.
type Restart struct {
	log        *logger.Logger
	agentInfo  info.Agent
	coord      restartCoordinator
	stateStore restartStateStore

	tamperProtectionFn func() bool // allows to inject the flag for tests, defaults to features.TamperProtection
	nowFn              func() time.Time

	// signatureValidationKeyFn returns the key used to verify the RESTART action
	// signature. It defaults to the live protection key. See
	// SetSignatureValidationKeyFn.
	signatureValidationKeyFn func() []byte
}

// NewRestart creates a new Restart handler.
func NewRestart(log *logger.Logger, agentInfo info.Agent, coord restartCoordinator, stateStore restartStateStore) *Restart {
	return &Restart{
		log:                log,
		agentInfo:          agentInfo,
		coord:              coord,
		stateStore:         stateStore,
		tamperProtectionFn: features.TamperProtection,
		nowFn:              time.Now,
		signatureValidationKeyFn: func() []byte {
			return coord.Protection().SignatureValidationKey
		},
	}
}

// SetSignatureValidationKeyFn overrides the source of the signature validation
// key used to verify the RESTART action. Managed mode uses it to keep verifying
// with the key captured at unenroll time after a REVERT_UNENROLL, until the
// policy Fleet re-sends restores the live protection key.
func (h *Restart) SetSignatureValidationKeyFn(fn func() []byte) {
	h.signatureValidationKeyFn = fn
}

// Handle handles the RESTART action.
func (h *Restart) Handle(ctx context.Context, a fleetapi.Action, ack acker.Acker) error {
	h.log.Debugf("handlerRestart: action '%+v' received", a)
	action, ok := a.(*fleetapi.ActionRestart)
	if !ok {
		return fmt.Errorf("invalid type, expected ActionRestart and received %T", a)
	}

	// Verify the action signature before restarting. When a signature validation
	// key is configured (tamper protection), the action must be signed and valid;
	// a missing or invalid signature rejects the action so the agent is not
	// restarted. The error is returned (not acked) so a potentially tampered action
	// is not acknowledged, mirroring the MIGRATE handler.
	verified, err := protection.VerifyActionSignature(action, h.signatureValidationKeyFn(), h.agentInfo.AgentID())
	if err != nil {
		return fmt.Errorf("restart action %s rejected: signature verification failed: %w", action.ActionID, err)
	}

	// For a signed action, the expiration is only trustworthy when it comes from
	// the verified signed envelope: the signature covers the signed payload, not
	// the action's outer JSON. Trusting the outer expiration would let an attacker
	// strip or extend it on an otherwise valid, expired signed action and have the
	// handler treat it as unexpired. Overwrite the outer value with the verified
	// one so the expiry check below operates on signed data. When the action is
	// unsigned (no key configured) verified is nil and the outer expiration is
	// used as-is.
	if verified != nil {
		action.ActionExpiration = verified.Expiration
	}

	// Do not restart if the action is expired or carries an invalid expiration.
	// In both cases we ack the error so Fleet learns about the failure instead
	// of silently restarting.
	exp, err := action.Expiration()
	switch {
	case err == nil:
		if h.nowFn().After(exp) {
			h.log.Warnf("handlerRestart: action '%s' expired at %s, skipping restart", action.ActionID, exp)
			action.Err = fmt.Errorf("restart action expired at %s", exp)
			return h.ackNow(ctx, ack, action)
		}
	case errors.Is(err, fleetapi.ErrNoExpiration):
		// No expiration set; the action never expires, proceed with the restart.
	default:
		// Malformed expiration timestamp; treat the action as invalid.
		h.log.Warnf("handlerRestart: action '%s' has an invalid expiration, skipping restart: %v", action.ActionID, err)
		action.Err = fmt.Errorf("restart action has an invalid expiration: %w", err)
		return h.ackNow(ctx, ack, action)
	}

	// Under tamper protection, Endpoint needs to receive the signed RESTART
	// action so it can react to the imminent restart. Mirrors the UPGRADE flow.
	if h.tamperProtectionFn() {
		state := h.coord.State()
		ucs := findMatchingUnitsByActionType(state, a.Type())
		if len(ucs) > 0 {
			if err := notifyUnitsOfProxiedAction(ctx, h.log, action, ucs, h.coord.PerformAction); err != nil {
				return err
			}
		} else {
			h.log.Debugf("No components running for %v action type", a.Type())
		}
	}

	// Persist the action before restarting so it can be acknowledged on the
	// next startup.
	h.stateStore.SetPendingAckAction(action)
	if err := h.stateStore.Save(); err != nil {
		return fmt.Errorf("failed to persist restart action to state store: %w", err)
	}

	if err := h.coord.Restart(ctx, action); err != nil {
		// The restart did not happen, so there will be no startup ack. Clear the
		// persisted action and ack the failure now so Fleet learns about it.
		h.stateStore.ClearPendingAckAction()
		if serr := h.stateStore.Save(); serr != nil {
			h.log.Warnf("failed to clear restart action from state store: %v", serr)
		}
		action.Err = err
		if aerr := h.ackNow(ctx, ack, action); aerr != nil {
			return errors.Join(err, aerr)
		}
		return err
	}

	return nil
}

// ackNow acknowledges the action and commits immediately.
func (h *Restart) ackNow(ctx context.Context, ack acker.Acker, action *fleetapi.ActionRestart) error {
	if err := ack.Ack(ctx, action); err != nil {
		return fmt.Errorf("failed to ack restart action: %w", err)
	}
	if err := ack.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit restart action ack: %w", err)
	}
	return nil
}
