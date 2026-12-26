// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package application

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/actions"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/actions/handlers"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/dispatcher"
	fleetgateway "github.com/elastic/elastic-agent/internal/pkg/agent/application/gateway/fleet"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/ttl"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	"github.com/elastic/elastic-agent/internal/pkg/agent/protection"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage/store"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker/fleet"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker/retrier"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/uploader"
	"github.com/elastic/elastic-agent/internal/pkg/hostinfo"
	"github.com/elastic/elastic-agent/internal/pkg/queue"
	"github.com/elastic/elastic-agent/internal/pkg/remote"
	"github.com/elastic/elastic-agent/internal/pkg/runner"
	"github.com/elastic/elastic-agent/pkg/backoff"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	agentclient "github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/features"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
)

// dispatchFlushInterval is the max time between calls to dispatcher.Dispatch
const dispatchFlushInterval = time.Minute * 5

// restartAcker is the subset of the fleet acker used to synchronously
// acknowledge a completed restart. It is kept separate from the lazy/buffered
// acker so a nil error is a genuine confirmation that Fleet received the ack.
type restartAcker interface {
	Ack(ctx context.Context, action fleetapi.Action) error
}

type managedConfigManager struct {
	log                      *logger.Logger
	agentInfo                info.Agent
	startupCfg               *configuration.Configuration
	cfg                      *configuration.Configuration
	client                   *remote.Client
	store                    storage.Store
	stateStore               *store.StateStore
	actionQueue              *queue.ActionQueue
	dispatcher               *dispatcher.ActionDispatcher
	runtime                  *runtime.Manager
	coord                    *coordinator.Coordinator
	fleetInitTimeout         time.Duration
	initialClientSetters     []actions.ClientSetter
	fleetAcker               *fleet.Acker
	restartAcker             restartAcker
	actionAcker              acker.Acker
	retrier                  *retrier.Retrier
	availableRollbacksSource ttl.ReadOnlySource
	hostInfo                 hostinfo.Source

	ch    chan coordinator.ConfigChange
	errCh chan error

	// appliedPolicies counts the policies the coordinator has applied since the
	// agent started, and appliedPoliciesAtRevert is its value when the last
	// REVERT_UNENROLL was applied. See awaitingPolicyAfterRevert.
	appliedPolicies         atomic.Uint64
	appliedPoliciesAtRevert atomic.Uint64
}

func newManagedConfigManager(log *logger.Logger, agentInfo info.Agent, startupCfg, cfg *configuration.Configuration, storeSaver storage.Store, runtime *runtime.Manager, fleetInitTimeout time.Duration, topPath string, client *remote.Client, fleetAcker *fleet.Acker, actionAcker acker.Acker, retrier *retrier.Retrier, stateStore *store.StateStore, actionQueue *queue.ActionQueue, source ttl.ReadOnlySource, hostInfo hostinfo.Source, clientSetters ...actions.ClientSetter) (*managedConfigManager, error) {
	actionDispatcher, err := dispatcher.New(log, topPath, handlers.NewDefault(log), actionQueue)
	if err != nil {
		return nil, fmt.Errorf("unable to initialize action dispatcher: %w", err)
	}

	return &managedConfigManager{
		log:                      log,
		agentInfo:                agentInfo,
		startupCfg:               startupCfg,
		cfg:                      cfg,
		client:                   client,
		store:                    storeSaver,
		stateStore:               stateStore,
		actionQueue:              actionQueue,
		dispatcher:               actionDispatcher,
		runtime:                  runtime,
		fleetInitTimeout:         fleetInitTimeout,
		ch:                       make(chan coordinator.ConfigChange),
		errCh:                    make(chan error),
		initialClientSetters:     clientSetters,
		fleetAcker:               fleetAcker,
		restartAcker:             fleetAcker,
		actionAcker:              actionAcker,
		retrier:                  retrier,
		availableRollbacksSource: source,
		hostInfo:                 hostInfo,
	}, nil
}

func (m *managedConfigManager) Run(ctx context.Context) error {
	// Check setup correctly in application (the actionDispatcher and coord must be set manually)
	if m.coord == nil {
		return errors.New("coord must be set before calling Run")
	}

	// A persisted UNENROLL means the agent was unenrolled as the first step of a
	// remote uninstall (Endpoint removed) and is awaiting the follow-up UNINSTALL.
	// Keep Fleet communication open so it can still receive the UNINSTALL action
	// (and its CANCEL) across restarts. The policy is deliberately
	// not restored (see the wasUnenrolled() guard below), so the agent stays
	// component-less until it is uninstalled. An agent-detected unenroll (invalid
	// API key) persists no action, so it is unaffected.
	if m.wasUnenrolled() {
		// An agent not awaiting a remote uninstall stays idle instead of keeping
		// Fleet communication open: Fleet performed a legacy unenroll that
		// invalidated its credentials, so check-ins would only fail, and the policy
		// is not restored for an unenrolled agent, so the initFleetServer branch
		// below would otherwise resurrect a fleet-server component on every restart.
		if !m.eligibleForRemoteUninstall() {
			m.log.Warnf("Elastic Agent was previously unenrolled. To reactivate please reconfigure or enroll again.")
			return nil
		}
		m.log.Info("Elastic Agent was unenrolled and is awaiting a Fleet UNINSTALL action; keeping Fleet communication open without restoring the policy")
	}

	// Reload ID because of win7 sync issue
	if err := m.agentInfo.ReloadID(ctx); err != nil {
		return err
	}

	// Create context that is cancelled on unenroll.
	gatewayCtx, gatewayCancel := context.WithCancel(ctx)
	defer gatewayCancel()

	// Initialize the actionDispatcher.
	policyChanger := m.initDispatcher(gatewayCancel)

	// Install the dispatcher's uninstall predicates before any action is
	// dispatched, including the policy/action restored from disk below, so a
	// persisted UNINSTALL is gated correctly on startup rather than slipping
	// through before the predicates are wired.
	//
	// The agent is the authoritative source of its own unenroll state, so the
	// dispatcher (not Fleet Server) enforces which actions are valid: an UNINSTALL
	// is rejected unless the agent has been unenrolled, and while awaiting the
	// uninstall only UNINSTALL/CANCEL/REQUEST_DIAGNOSTICS are accepted.
	m.dispatcher.SetWasUnenrolled(m.wasUnenrolled)

	// The remote uninstall capability can be disabled per-agent from Fleet via the
	// policy feature flag (agent.features.remote_uninstall.enabled: false). When it
	// is disabled the dispatcher rejects UNINSTALL actions; the agent also stops
	// advertising the "uninstallable" capability in its local metadata (see
	// info.NewECSMetadata), so Fleet should not deliver an UNINSTALL in the first
	// place. While awaiting uninstall the flag captured at unenroll time is used,
	// since the empty unenroll policy reset the live feature flags.
	m.dispatcher.SetRemoteUninstallEnabled(m.remoteUninstallEnabled)

	// Surface a visible "Uninstall pending" state while an UNINSTALL action waits
	// out its start_time in the queue, and clear it once the action executes,
	// is cancelled, or expires. Runs on the single dispatcher goroutine, so the
	// uninstallPendingSet flag needs no synchronization.
	uninstallPendingSet := false
	m.dispatcher.SetUninstallPendingObserver(func(pending *fleetapi.ActionUninstall) {
		if pending != nil {
			msg := "Uninstall pending"
			if st, err := pending.StartTime(); err == nil {
				msg = fmt.Sprintf("Uninstall pending, executes at %s", st.UTC().Format(time.RFC3339))
			}
			m.coord.SetOverrideState(agentclient.Stopping, msg)
			uninstallPendingSet = true
			return
		}
		// Only clear if we set it, so we don't clobber another override state
		// (e.g. an in-progress upgrade or the uninstaller's own "Uninstalling").
		if uninstallPendingSet {
			m.coord.ClearOverrideState()
			uninstallPendingSet = false
		}
	})

	// Reject an UNINSTALL action with a missing/invalid signature on receipt so it
	// is never scheduled into the queue. On success, overwrite the outer expiration
	// with the verified signed one so the queue's expiration check operates on
	// signed data (the signature covers the signed payload, not the action's
	// mutable outer JSON). When the action is unsigned (no key configured) verified
	// is nil and the outer expiration is left as-is. While awaiting uninstall the
	// key captured at unenroll time is used, since the empty unenroll policy reset
	// the live protection key.
	m.dispatcher.SetUninstallSignatureVerifier(func(a *fleetapi.ActionUninstall) error {
		verified, err := protection.VerifyActionSignature(a, m.uninstallSignatureValidationKey(), m.agentInfo.AgentID())
		if err != nil {
			return err
		}
		if verified != nil {
			a.ActionExpiration = verified.Expiration
		}
		return nil
	})

	// Create ackers to enqueue/retry failed acks
	if err := m.coord.AckUpgrade(ctx, m.actionAcker); err != nil {
		m.log.Warnf("Failed to ack upgrade: %v", err)
	}

	// Acknowledge a completed restart, if one was pending. This runs in the
	// background and retries until Fleet confirms receipt or the action
	// expires; the action stays persisted until then so it survives further
	// restarts.
	m.ackPendingRestart(ctx)

	// Run the retrier.
	retrierRun := make(chan bool)
	retrierCtx, retrierCancel := context.WithCancel(ctx)
	defer func() {
		retrierCancel()
		<-retrierRun
	}()
	go func() {
		m.retrier.Run(retrierCtx)
		close(retrierRun)
	}()

	if m.cfg.Fleet.Server == nil {
		for _, cs := range m.initialClientSetters {
			cs.SetClient(m.client)
		}
	}

	action := m.stateStore.Action()
	stateRestored := false
	if action != nil && !m.wasUnenrolled() {
		// TODO(ph) We will need an improvement on fleet, if there is an error while dispatching a
		// persisted action on disk we should be able to ask Fleet to get the latest configuration.
		// But at the moment this is not possible because the policy change was acked.
		m.log.Info("restoring current policy from disk")
		m.dispatcher.Dispatch(ctx, m.coord.SetUpgradeDetails, m.actionAcker, action)
		stateRestored = true
	}

	// In the case this Elastic Agent is running a Fleet Server; we need to ensure that
	// the Fleet Server is running before the Fleet gateway is started.
	if m.cfg.Fleet.Server != nil {
		if stateRestored {
			err := m.waitForFleetServer(ctx)
			if err != nil {
				return fmt.Errorf("failed to initialize Fleet Server: %w", err)
			}
		} else {
			err := m.initFleetServer(ctx)
			if err != nil {
				return fmt.Errorf("failed to initialize Fleet Server: %w", err)
			}
		}
	}

	var stateFetcher fleetgateway.StateFetcher
	if m.cfg.Fleet.Checkin.IsModeOnStateChanged() {
		gatewayStateSub := m.coord.StateSubscribe(ctx, 32)
		stateFetcher = fleetgateway.NewFastCheckinStateFetcher(m.log, m.coord.State, gatewayStateSub)
	} else {
		stateFetcher = fleetgateway.NewCheckinStateFetcher(m.coord.State)
	}
	m.log.Infof("running managed config manager with checkin mode: %s", m.cfg.Fleet.Checkin.GetMode())

	gateway, err := fleetgateway.New(
		m.log,
		m.agentInfo,
		m.client,
		m.actionAcker,
		m.stateStore,
		stateFetcher,
		m.cfg.Fleet.Checkin,
		m.availableRollbacksSource,
		m.hostInfo,
	)
	if err != nil {
		return err
	}

	// Not running a Fleet Server so the gateway and acker can be changed based on the configuration change.
	if m.cfg.Fleet.Server == nil {
		policyChanger.AddSetter(gateway)
		policyChanger.AddSetter(m.fleetAcker)

		for _, cs := range m.initialClientSetters {
			policyChanger.AddSetter(cs)
		}
	} else {
		// locally managed fleet server
		// init with local address
		for _, cs := range m.initialClientSetters {
			cs.SetClient(m.client)
		}
	}

	// Proxy errors from the gateway to our own channel.
	gatewayErrorsRunner := runner.Start(context.Background(), func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case err := <-gateway.Errors():
				m.errCh <- err
			}
		}
	})

	// Run the gateway.
	gatewayRunner := runner.Start(gatewayCtx, func(ctx context.Context) error {
		defer gatewayErrorsRunner.Stop()
		if m.cfg.Fleet.Checkin.IsModeOnStateChanged() {
			stateWatch := runner.Start(context.Background(), stateFetcher.StartStateWatch)
			defer stateWatch.Stop()
		}
		return gateway.Run(ctx)
	})

	go runDispatcher(ctx, m.dispatcher, gateway, m.coord.SetUpgradeDetails, m.actionAcker, dispatchFlushInterval)

	<-ctx.Done()
	return gatewayRunner.Err()
}

const (
	restartAckBackoffInit = 1 * time.Second
	restartAckBackoffMax  = 1 * time.Minute
)

// ackPendingRestart acknowledges a restart action that was persisted before the
// agent re-executed. Unlike the upgrade ack, we cannot rely on a single
// (possibly buffered) ack being delivered: the action remains persisted until
// Fleet actually confirms receipt, so it is retried on every startup as well as
// in-session via the background loop started here. If the action has expired,
// Fleet has already inferred the failure, so we simply discard it.
func (m *managedConfigManager) ackPendingRestart(ctx context.Context) {
	action := m.stateStore.PendingAckAction()
	if action == nil {
		return
	}

	if m.restartActionExpired(action, time.Now()) {
		m.log.Warnf("restart action %q expired or has an invalid expiration before it could be acknowledged; discarding", action.ID())
		m.clearPendingRestart()
		return
	}

	m.log.Infof("acknowledging completed restart action %q", action.ID())
	go m.retryAckPendingRestart(ctx, action)
}

// retryAckPendingRestart synchronously acks the action against Fleet, retrying
// with exponential backoff until it succeeds, the action expires, or the
// context is cancelled. On success or expiration the persisted action is
// cleared; on cancellation it is left in place to be retried on the next
// startup.
func (m *managedConfigManager) retryAckPendingRestart(ctx context.Context, action fleetapi.Action) {
	bo := backoff.NewExpBackoff(ctx.Done(), restartAckBackoffInit, restartAckBackoffMax)
	for {
		// Use the fleet acker directly (not the lazy/buffered acker) so a nil
		// error is a genuine confirmation that Fleet received the ack.
		err := m.restartAcker.Ack(ctx, action)
		if err == nil {
			m.log.Infof("restart action %q acknowledged", action.ID())
			m.clearPendingRestart()
			return
		}

		if m.restartActionExpired(action, time.Now()) {
			m.log.Warnf("restart action %q expired or has an invalid expiration before its ack could be delivered; discarding", action.ID())
			m.clearPendingRestart()
			return
		}

		m.log.Warnf("failed to ack restart action %q, will retry: %v", action.ID(), err)
		if !bo.Wait() {
			// Context cancelled; leave the action persisted for the next startup.
			return
		}
	}
}

// restartActionExpired reports whether a persisted restart action should be
// discarded instead of acknowledged: either its expiration is in the past, or
// it carries a malformed expiration. A malformed expiration is treated as
// expired so an invalid action is discarded rather than retried indefinitely.
func (m *managedConfigManager) restartActionExpired(action fleetapi.Action, now time.Time) bool {
	sa, ok := action.(fleetapi.ScheduledAction)
	if !ok {
		return false
	}
	exp, err := sa.Expiration()
	if errors.Is(err, fleetapi.ErrNoExpiration) {
		// No expiration set; the action never expires.
		return false
	}
	if err != nil {
		// Malformed expiration; treat as expired so the invalid action is
		// discarded rather than persisted and retried forever.
		return true
	}
	return now.After(exp)
}

// clearPendingRestart removes the persisted pending-ack restart action.
func (m *managedConfigManager) clearPendingRestart() {
	m.stateStore.ClearPendingAckAction()
	if err := m.stateStore.Save(); err != nil {
		m.log.Warnf("failed to clear pending restart action from state store: %v", err)
	}
}

// runDispatcher passes actions collected from gateway to dispatcher or calls Dispatch with no actions every flushInterval.
func runDispatcher(ctx context.Context, actionDispatcher dispatcher.Dispatcher, fleetGateway coordinator.FleetGateway, detailsSetter details.Observer, actionAcker acker.Acker, flushInterval time.Duration) {
	t := time.NewTimer(flushInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C: // periodically call the dispatcher to handle scheduled actions.
			actionDispatcher.Dispatch(ctx, detailsSetter, actionAcker)
			t.Reset(flushInterval)
		case actions := <-fleetGateway.Actions():
			actionDispatcher.Dispatch(ctx, detailsSetter, actionAcker, actions...)
			t.Reset(flushInterval)
		}
	}
}

// ActionErrors returns the error channel for actions.
// May return errors for fleet managed errors.
func (m *managedConfigManager) ActionErrors() <-chan error {
	return m.dispatcher.Errors()
}

func (m *managedConfigManager) Errors() <-chan error {
	return m.errCh
}

func (m *managedConfigManager) Watch() <-chan coordinator.ConfigChange {
	return m.ch
}

func (m *managedConfigManager) wasUnenrolled() bool {
	return m.stateStore.Action() != nil &&
		m.stateStore.Action().Type() == fleetapi.ActionTypeUnenroll
}

// uninstallSignatureValidationKey returns the key used to verify a remote
// UNINSTALL action signature. While the agent is awaiting the uninstall (it was
// unenrolled as the first step), the empty unenroll policy has reset the live
// protection key, so the key captured at unenroll time and persisted in the
// state store is used instead; otherwise see actionSignatureValidationKey.
func (m *managedConfigManager) uninstallSignatureValidationKey() []byte {
	if m.wasUnenrolled() {
		if key, _, ok := m.stateStore.UninstallContext(); ok {
			return key
		}
	}
	return m.actionSignatureValidationKey()
}

// actionSignatureValidationKey returns the key used to verify signed actions
// outside the awaiting-uninstall state. After a REVERT_UNENROLL and until the
// coordinator applies a policy, the live protection key is still the one reset
// by the empty unenroll policy, and an empty key skips cryptographic
// verification, so the key captured at unenroll time is used instead; otherwise
// the live protection key is used.
func (m *managedConfigManager) actionSignatureValidationKey() []byte {
	if m.awaitingPolicyAfterRevert() {
		if key, _, ok := m.stateStore.UninstallContext(); ok {
			return key
		}
	}
	return m.coord.Protection().SignatureValidationKey
}

// awaitingPolicyAfterRevert reports whether a REVERT_UNENROLL took the agent out
// of the awaiting-uninstall state and the coordinator has not applied a policy,
// and with it the protection configuration, since. The policy change handler
// saves a POLICY_CHANGE before the coordinator applies it, and applying it can
// fail before the protection configuration is installed, so only an applied
// policy ends this state.
//
// The REVERT_UNENROLL keeps the persisted uninstall context. After a restart the
// counters start from zero, so the state lasts until the first applied policy;
// until then the live protection key is empty anyway.
func (m *managedConfigManager) awaitingPolicyAfterRevert() bool {
	if m.wasUnenrolled() {
		return false
	}
	if _, _, ok := m.stateStore.UninstallContext(); !ok {
		return false
	}
	return m.appliedPolicies.Load() == m.appliedPoliciesAtRevert.Load()
}

// captureUninstallContext returns the security context (signature validation key
// and advertised uninstallable capability) that the UNENROLL handler persists so
// a follow-up remote UNINSTALL can be validated and the keep-open decision made
// after the empty unenroll policy resets the live values. It goes through the
// retained-context helpers rather than reading the live values directly, so a
// repeated UNENROLL (the agent is already awaiting uninstall) preserves the
// originally captured key and eligibility instead of overwriting them with the
// now-reset live values, which would let an unsigned UNINSTALL pass verification.
func (m *managedConfigManager) captureUninstallContext() ([]byte, bool) {
	return m.uninstallSignatureValidationKey(), m.eligibleForRemoteUninstall()
}

// remoteUninstallEnabled reports whether the remote-uninstall capability is
// enabled. While the agent is awaiting the uninstall it returns the uninstallable
// capability advertised at unenroll time (captured in the uninstall context),
// because the empty unenroll policy has reset the live flag and preconditions can
// change before a later start; otherwise it returns the live flag. An unenrolled
// agent with no captured context was not unenrolled through the remote-uninstall
// flow, so it is reported as disabled.
func (m *managedConfigManager) remoteUninstallEnabled() bool {
	if m.wasUnenrolled() {
		_, eligible, ok := m.stateStore.UninstallContext()
		return ok && eligible
	}
	return features.RemoteUninstall()
}

// eligibleForRemoteUninstall reports whether the agent is awaiting a follow-up
// remote UNINSTALL after an UNENROLL, i.e. it advertised the uninstallable
// capability. While awaiting it returns the value captured at unenroll time, so
// the decision matches what the agent advertised to Fleet (which chose the
// pending-uninstall over the legacy unenroll) even if a precondition such as
// running under the service supervisor changes before a later start; otherwise it
// computes the live value. When not eligible, Fleet performed a legacy unenroll
// that invalidates the agent's credentials, so no Fleet gateway is kept open for
// an UNINSTALL that is not coming.
func (m *managedConfigManager) eligibleForRemoteUninstall() bool {
	if m.wasUnenrolled() {
		_, eligible, ok := m.stateStore.UninstallContext()
		return ok && eligible
	}
	return features.RemoteUninstall() && info.RemoteUninstallEligible(m.agentInfo)
}

func (m *managedConfigManager) initFleetServer(ctx context.Context) error {
	if m.fleetInitTimeout == 0 {
		m.fleetInitTimeout = 30 * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, m.fleetInitTimeout)
	defer cancel()

	m.log.Debugf("injecting basic fleet-server for first start, will wait %s", m.fleetInitTimeout)
	select {
	case <-ctx.Done():
		return fmt.Errorf("timeout while waiting for fleet server start: %w", ctx.Err())
	case m.ch <- &localConfigChange{newFleetServerInputConfig()}:
	}

	return m.waitForFleetServer(ctx)
}

func (m *managedConfigManager) waitForFleetServer(ctx context.Context) error {
	m.log.Debugf("watching Fleet Server component state")

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sub := m.runtime.SubscribeAll(ctx)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case compState := <-sub.Ch():
			if compState.Component.InputSpec != nil && compState.Component.InputSpec.InputType == "fleet-server" {
				if fleetServerRunning(compState.State) {
					m.log.With("state", compState.State).Debugf("Fleet Server is running")
					return nil
				}
				m.log.With("state", compState.State).Debugf("Fleet Server is not running")
			}
		}
	}
}

func fleetServerRunning(state runtime.ComponentState) bool {
	if state.State == client.UnitStateHealthy {
		if len(state.Units) == 0 {
			return false
		}
		for _, unit := range state.Units {
			if unit.State != client.UnitStateHealthy {
				return false
			}
		}
		return true
	}
	return false
}

func (m *managedConfigManager) initDispatcher(canceller context.CancelFunc) *handlers.PolicyChangeHandler {
	settingsHandler := handlers.NewSettingsHandler(
		m.log,
		m.agentInfo,
		m.coord,
	)

	policyChanger := handlers.NewPolicyChangeHandler(
		m.log,
		m.agentInfo,
		m.startupCfg,
		m.cfg,
		m.store,
		m.stateStore,
		m.ch,
		m.coord,
	)

	policyChanger.SetPolicyAppliedFn(func() { m.appliedPolicies.Add(1) })
	m.dispatcher.MustRegister(
		&fleetapi.ActionPolicyChange{},
		policyChanger,
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionPolicyReassign{},
		handlers.NewPolicyReassign(m.log),
	)

	unenrollHandler := handlers.NewUnenroll(
		m.log,
		m.coord,
		m.ch,
		[]context.CancelFunc{canceller},
		m.stateStore,
	)
	// Capture the security context before the empty unenroll policy resets it, so
	// a follow-up remote UNINSTALL can still be validated (see UninstallContext).
	unenrollHandler.SetCaptureUninstallContextFn(m.captureUninstallContext)
	// Keep the Fleet gateway open after an UNENROLL only for an agent eligible for
	// a follow-up remote uninstall; otherwise close it (Fleet did a legacy unenroll
	// that invalidated the agent's credentials).
	unenrollHandler.SetEligibleForRemoteUninstallFn(m.eligibleForRemoteUninstall)
	m.dispatcher.MustRegister(
		&fleetapi.ActionUnenroll{},
		unenrollHandler,
	)

	// REVERT_UNENROLL returns an agent awaiting a remote uninstall to normal
	// operation. While awaiting, the live protection key has been reset by the
	// empty unenroll policy, so verify the REVERT_UNENROLL signature with the key
	// captured at unenroll time (the same key used for the UNINSTALL).
	revertUnenrollHandler := handlers.NewRevertUnenroll(
		m.log,
		m.agentInfo,
		m.stateStore,
		m.actionQueue,
		m.uninstallSignatureValidationKey,
	)
	// Keep verifying with the retained key until the coordinator applies a policy
	// after this revert (see awaitingPolicyAfterRevert).
	revertUnenrollHandler.SetRevertedFn(func() {
		m.appliedPoliciesAtRevert.Store(m.appliedPolicies.Load())
	})
	m.dispatcher.MustRegister(
		&fleetapi.ActionRevertUnenroll{},
		revertUnenrollHandler,
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionUpgrade{},
		handlers.NewUpgrade(m.log, m.coord),
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionSettings{},
		settingsHandler,
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionCancel{},
		handlers.NewCancel(
			m.log,
			m.actionQueue,
		),
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionDiagnostics{},
		handlers.NewDiagnostics(
			m.log,
			paths.Top(), // TODO: stop using global state
			m.coord,
			m.cfg.Settings.MonitoringConfig.Diagnostics.Limit,
			uploader.New(m.agentInfo.AgentID(), m.client, m.cfg.Settings.MonitoringConfig.Diagnostics.Uploader),
		),
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionApp{},
		handlers.NewAppAction(m.log, m.coord, m.agentInfo.AgentID()),
	)

	migrateHandler := handlers.NewMigrate(m.log, m.agentInfo, m.coord)
	migrateHandler.SetSignatureValidationKeyFn(m.actionSignatureValidationKey)
	m.dispatcher.MustRegister(
		&fleetapi.ActionMigrate{},
		migrateHandler,
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionPrivilegeLevelChange{},
		handlers.NewPrivilegeLevelChange(m.log, m.coord, m.ch),
	)

	restartHandler := handlers.NewRestart(m.log, m.agentInfo, m.coord, m.stateStore)
	restartHandler.SetSignatureValidationKeyFn(m.actionSignatureValidationKey)
	m.dispatcher.MustRegister(
		&fleetapi.ActionRestart{},
		restartHandler,
	)

	uninstallHandler := handlers.NewUninstall(m.log, m.agentInfo, m.coord)
	// While the agent is awaiting a remote uninstall, the live protection key has
	// been reset by the empty unenroll policy, so verify the UNINSTALL signature
	// with the key captured at unenroll time. This is the only signature check for
	// an UNINSTALL restored from the persisted queue on restart.
	uninstallHandler.SetSignatureValidationKeyFn(m.uninstallSignatureValidationKey)
	m.dispatcher.MustRegister(
		&fleetapi.ActionUninstall{},
		uninstallHandler,
	)

	m.dispatcher.MustRegister(
		&fleetapi.ActionUnknown{},
		handlers.NewUnknown(m.log),
	)

	return policyChanger
}
