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

	// eligibleForRemoteUninstallFn reports whether the agent is awaiting a follow-up
	// remote UNINSTALL after this unenroll (it advertised the uninstallable
	// capability). When it reports false the gateway is closed on UNENROLL rather
	// than kept open, because Fleet performed a legacy unenroll that invalidated the
	// agent's credentials. It is wired by managed mode; when nil the gateway is kept
	// open for a Fleet-delivered UNENROLL (the default used in standalone/tests).
	eligibleForRemoteUninstallFn func() bool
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

// SetEligibleForRemoteUninstallFn wires the predicate reporting whether the agent
// is awaiting a follow-up remote UNINSTALL after this unenroll. See the
// eligibleForRemoteUninstallFn field.
func (h *Unenroll) SetEligibleForRemoteUninstallFn(fn func() bool) {
	h.eligibleForRemoteUninstallFn = fn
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
			key, remoteUninstall := h.captureUninstallContextFn()
			h.stateStore.SetUninstallContext(key, remoteUninstall)
		}

		// Persist the unenroll marker and the captured context before stopComponents
		// publishes the empty policy below: applying that empty policy acknowledges
		// the UNENROLL to Fleet, so the agent must first durably record that it is
		// awaiting the uninstall. Otherwise a crash or a failed save would leave
		// Fleet expecting an uninstall while the restarted agent restores its old
		// policy and rejects the follow-up UNINSTALL.
		//
		// SaveAction writes to disk first and only marks the agent unenrolled in
		// memory on success, so a failed save leaves the agent cleanly enrolled and
		// functional rather than stuck half-unenrolled (awaiting-uninstall in memory
		// while stopComponents never ran). On error, return before publishing the
		// empty policy so the UNENROLL is not acknowledged; the agent stays enrolled.
		if err := h.stateStore.SaveAction(a); err != nil {
			return fmt.Errorf("failed to persist unenroll state before stopping components: %w", err)
		}
	}

	// Generate empty policy change, this removing all the running components
	stopComponents(ctx, h.ch, a, acker)

	// A Fleet-delivered UNENROLL from an agent awaiting a remote uninstall keeps the
	// Fleet gateway open so the agent keeps checking in and can still receive the
	// follow-up UNINSTALL action (and its CANCEL). Fleet Server keeps the agent's
	// access key valid while it is pending uninstall; the agent itself enforces that
	// it only acts on UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS while awaiting the
	// uninstall (see the dispatcher's uninstall gate).
	//
	// Otherwise close the gateway: an agent-detected unenroll (IsDetected, e.g. an
	// invalid API key) cannot keep communicating, and an agent not eligible for
	// remote uninstall got a legacy unenroll from Fleet that invalidated its
	// credentials, so keeping the gateway open would only retry check-ins that fail.
	if action.IsDetected || (h.eligibleForRemoteUninstallFn != nil && !h.eligibleForRemoteUninstallFn()) {
		for _, c := range h.closers {
			c()
		}
	}

	return nil
}
