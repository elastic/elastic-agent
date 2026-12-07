// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"fmt"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/features"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

const (
	unenrollTimeout = 15 * time.Second
)

type stateStore interface {
	SetAction(fleetapi.Action)
	AckToken() string
	SetAckToken(ackToken string)
	Save() error
	Action() fleetapi.Action
	SaveAction(fleetapi.Action) error
	SetUninstallContext(signatureValidationKey []byte, remoteUninstall bool)
}

// Unenroll results in  running agent entering idle state, non managed non standalone.
// For it to be operational again it needs to be either enrolled or reconfigured.
type Unenroll struct {
	log        *logger.Logger
	coord      actionCoordinator
	ch         chan coordinator.ConfigChange
	closers    []context.CancelFunc
	stateStore stateStore

	tamperProtectionFn func() bool // allows to inject the flag for tests, defaults to features.TamperProtection

	// captureUninstallContextFn returns the security context (signature
	// validation key and remote-uninstall feature flag) in effect at unenroll
	// time, captured before stopComponents applies the empty policy that resets
	// them. It is wired by managed mode (where the full coordinator is available);
	// when nil (e.g. in tests or standalone mode) no context is captured.
	captureUninstallContextFn func() (signatureValidationKey []byte, remoteUninstall bool)

	// runningFleetServerFn reports whether this agent hosts its own Fleet Server.
	// Such an agent is excluded from remote uninstall, so on UNENROLL the gateway
	// is closed rather than kept open for a follow-up UNINSTALL. When nil it is
	// treated as false.
	runningFleetServerFn func() bool
}

// NewUnenroll creates a new Unenroll handler.
func NewUnenroll(
	log *logger.Logger,
	coord actionCoordinator,
	ch chan coordinator.ConfigChange,
	closers []context.CancelFunc,
	stateStore stateStore,
) *Unenroll {
	return &Unenroll{
		log:                log,
		coord:              coord,
		ch:                 ch,
		closers:            closers,
		stateStore:         stateStore,
		tamperProtectionFn: features.TamperProtection,
	}
}

// SetCaptureUninstallContextFn wires the function used to capture the security
// context (signature validation key and remote-uninstall feature flag) at
// unenroll time so a follow-up remote UNINSTALL can still be validated. See the
// captureUninstallContextFn field.
func (h *Unenroll) SetCaptureUninstallContextFn(fn func() (signatureValidationKey []byte, remoteUninstall bool)) {
	h.captureUninstallContextFn = fn
}

// SetRunningFleetServerFn wires the predicate reporting whether the agent hosts
// its own Fleet Server. See the runningFleetServerFn field.
func (h *Unenroll) SetRunningFleetServerFn(fn func() bool) {
	h.runningFleetServerFn = fn
}

// Handle handles UNENROLL action.
func (h *Unenroll) Handle(ctx context.Context, a fleetapi.Action, acker acker.Acker) error {
	return h.handle(ctx, a, acker, unenrollTimeout)
}

func (h *Unenroll) handle(ctx context.Context, a fleetapi.Action, acker acker.Acker, timeout time.Duration) error {
	h.log.Debugf("handlerUnenroll: action '%+v' received", a)
	action, ok := a.(*fleetapi.ActionUnenroll)
	if !ok {
		return fmt.Errorf("invalid type, expected ActionUnenroll and received %T", a)
	}

	if h.tamperProtectionFn() {
		// Find inputs that want to receive UNENROLL action
		// Endpoint needs to receive a signed UNENROLL action in order to be able to uncontain itself
		state := h.coord.State()
		ucs := findMatchingUnitsByActionType(state, a.Type())
		if len(ucs) > 0 {
			err := notifyUnitsOfProxiedAction(ctx, h.log, action, ucs, h.coord.PerformAction)
			if err != nil {
				return err
			}
		} else {
			// Log and continue
			h.log.Debugf("No components running for %v action type", a.Type())
		}
	}

	// remoteUninstall records whether this agent is eligible for a follow-up remote
	// UNINSTALL (the agent.features.remote_uninstall.enabled flag captured below).
	// It defaults to true so that, absent a capture function (e.g. in tests), the
	// legacy "keep the gateway open on a Fleet UNENROLL" behavior is preserved.
	remoteUninstall := true

	if action.IsDetected {
		// not from Fleet; so we set it to nil so policyChange doesn't ack it
		a = nil
	} else {
		// A Fleet-delivered UNENROLL is the first step of the remote-uninstall
		// flow. Capture the signature validation key and remote-uninstall feature
		// flag now, before stopComponents applies the empty policy that resets
		// them, so the follow-up UNINSTALL action can still be signature-verified
		// and gated even after a restart.
		if h.captureUninstallContextFn != nil {
			var key []byte
			key, remoteUninstall = h.captureUninstallContextFn()
			h.stateStore.SetUninstallContext(key, remoteUninstall)
		}

		// Persist the unenroll marker and the captured context before stopComponents
		// publishes the empty policy below: applying that empty policy acknowledges
		// the UNENROLL to Fleet, so the agent must first durably record that it is
		// awaiting the uninstall. Otherwise a crash or a failed save would leave
		// Fleet expecting an uninstall while the restarted agent restores its old
		// policy and rejects the follow-up UNINSTALL. On a persistence error, return
		// without unenrolling so the action is not acked and Fleet retries.
		//
		// SaveAction writes to disk first and only updates the in-memory action on
		// success, so a failed save leaves wasUnenrolled() false and the action
		// retriable, rather than marking the agent unenrolled in memory while
		// stopComponents never ran (which would then wedge the dispatcher gate).
		if err := h.stateStore.SaveAction(a); err != nil {
			return fmt.Errorf("failed to persist unenroll state before stopping components: %w", err)
		}
	}

	// Generate empty policy change, this removing all the running components
	stopComponents(ctx, h.ch, a, acker)

	// A Fleet-delivered UNENROLL is the first step of the remote-uninstall flow:
	// keep the Fleet gateway open so the agent keeps checking in and can still
	// receive the follow-up UNINSTALL action (and its grace-period CANCEL). Fleet
	// Server keeps the agent's access key valid while it is pending uninstall; the
	// agent itself enforces that it only acts on UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS
	// while awaiting the uninstall (see the dispatcher's uninstall gate).
	//
	// Close the gateway loop instead when the agent will not (or cannot) wait for a
	// follow-up UNINSTALL:
	//   - an agent-detected unenroll (IsDetected, e.g. an invalid API key) is not
	//     part of the flow and cannot keep communicating;
	//   - an agent that runs its own Fleet Server is excluded from remote uninstall,
	//     and stopComponents just stopped its local Fleet Server, so keeping the
	//     gateway open would only retry check-ins against a dead endpoint until the
	//     process restarts (where managedConfigManager.Run keeps it idle);
	//   - the remote uninstall capability is disabled for this agent
	//     (agent.features.remote_uninstall.enabled: false, captured above before the
	//     empty policy resets it), so Fleet performed a legacy unenroll that
	//     invalidates the agent's credentials and no UNINSTALL is coming; keeping the
	//     gateway open would only retry unauthorized check-ins.
	if action.IsDetected || (h.runningFleetServerFn != nil && h.runningFleetServerFn()) || !remoteUninstall {
		for _, c := range h.closers {
			c()
		}
	}

	return nil
}
