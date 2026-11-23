// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package coordinator

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/component/componentstatus"

	"github.com/elastic/elastic-agent/internal/pkg/composable"

	k8sutil "github.com/elastic/elastic-agent/internal/pkg/agent/application/kubernetes"
	monitoringCfg "github.com/elastic/elastic-agent/internal/pkg/core/monitoring/config"
	"github.com/elastic/elastic-agent/internal/pkg/otel/translate"
	"github.com/elastic/elastic-agent/internal/pkg/release"
	"github.com/elastic/elastic-agent/pkg/backoff"

	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/status"

	"go.elastic.co/apm/v2"
	"go.opentelemetry.io/collector/confmap"
	gproto "google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/cpulimit"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/enroll"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/reexec"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade"
	upgradeErrors "github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/artifact/download/errors"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/protection"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/transpiler"
	"github.com/elastic/elastic-agent/internal/pkg/capabilities"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/diagnostics"
	internalfleetapi "github.com/elastic/elastic-agent/internal/pkg/fleetapi"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	fleetapiClient "github.com/elastic/elastic-agent/internal/pkg/fleetapi/client"
	"github.com/elastic/elastic-agent/internal/pkg/hostinfo"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	agentclient "github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/control/v2/cproto"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/ecsmeta"
	"github.com/elastic/elastic-agent/pkg/features"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/limits"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
	"github.com/elastic/elastic-agent/pkg/utils"
	"github.com/elastic/elastic-agent/pkg/utils/broadcaster"
)

const (
	fleetServer = "fleet-server"
	endpoint    = "endpoint"
)

var ErrNotManaged = errors.New("unmanaged agent")

var ErrContainerNotSupported = errors.New("unsupported action: agent runs in a container")

var ErrFleetServer = errors.New("unsupported action: agent runs Fleet server")

// ErrNotUpgradable error is returned when upgrade cannot be performed.
var ErrNotUpgradable = errors.New(
	"cannot be upgraded; must be installed with install sub-command and " +
		"running under control of the systems supervisor")

// ErrNotRestartable error is returned when a restart cannot be performed
// because the agent is not running in an environment where a re-execution
// would be recovered.
var ErrNotRestartable = errors.New(
	"cannot be restarted; must be running under the control of the system " +
		"supervisor (an installed, DEB or RPM agent running as a service)")

// ErrNotUninstallable error is returned when an uninstall cannot be performed
// because the agent is not an installed, self-managed agent (for example when
// running from a non-installed binary). Uninstall in a container is reported
// separately with ErrContainerNotSupported.
var ErrNotUninstallable = errors.New(
	"cannot be uninstalled; must be an installed agent running under the service supervisor")

// ErrUninstallRequiresRoot error is returned when an uninstall cannot be
// performed because the agent process lacks the administrator/root privileges
// required to remove the service. This is the case for unprivileged
// installations whose service runs as a non-root user; such an agent cannot
// uninstall itself and the action is acknowledged as failed instead of failing
// silently.
var ErrUninstallRequiresRoot = errors.New(
	"cannot be uninstalled; requires administrator (root) privileges")

// UninstallFleetAckActionIDFlag is the name of the hidden uninstall sub-command
// flag that carries the Fleet UNINSTALL action ID. The detached uninstaller uses
// it to acknowledge the action to Fleet. It is defined here because the
// coordinator builds the uninstall invocation; the uninstall command registers
// the flag under the same name.
const UninstallFleetAckActionIDFlag = "fleet-ack-action-id"

// ErrUpgradeInProgress error is returned if two or more upgrades are
// attempted at the same time.
var ErrUpgradeInProgress = errors.New("upgrade already in progress")

var enrollDelay = 1 * time.Second // max delay to start enrollment
// ReExecManager provides an interface to perform re-execution of the entire agent.
type ReExecManager interface {
	ReExec(callback reexec.ShutdownCallbackFn, argOverrides ...string)
}

// UpgradeManager provides an interface to perform the upgrade action for the agent.
type UpgradeManager interface {
	// Upgradeable returns true if can be upgraded.
	Upgradeable() bool

	// Reload reloads the configuration for the upgrade manager.
	Reload(rawConfig *config.Config) error

	// Upgrade upgrades running agent.
	Upgrade(ctx context.Context, version string, rollback bool, sources []string, action *fleetapi.ActionUpgrade, details *details.Details, skipVerifyOverride bool, skipDefaultPgp bool, pgpBytes []string, opts ...upgrade.Option) (_ reexec.ShutdownCallbackFn, err error)

	// Ack is used on startup to check if the agent has upgraded and needs to send an ack for the action
	Ack(ctx context.Context, acker acker.Acker) error

	// AckAction is used to ack not persisted action.
	AckAction(ctx context.Context, acker acker.Acker, action fleetapi.Action) error

	// MarkerWatcher returns a watcher for the upgrade marker.
	MarkerWatcher() upgrade.MarkerWatcher
}

// MonitorManager provides an interface to perform the monitoring action for the agent.
type MonitorManager interface {
	// Enabled when configured to collect metrics/logs.
	Enabled() bool

	// Reload reloads the configuration for the monitoring manager.
	Reload(rawConfig *config.Config) error

	// MonitoringConfig injects monitoring configuration into resolved ast tree.
	// args:
	// - the existing config policy
	// - a list of the expected running components
	// - a map of component IDs to the PIDs of the running components.
	MonitoringConfig(map[string]interface{}, []component.Component, map[string]uint64) (map[string]interface{}, error)

	// ComponentMonitoringConfig returns monitoring configuration for the component application, if applicable.
	ComponentMonitoringConfig(unitID, binary string) map[string]any
}

// Runner provides interface to run a manager and receive running errors.
type Runner interface {
	// Run runs the manager.
	Run(context.Context) error

	// Errors returns the channel to listen to errors on.
	//
	// A manager should send a nil error to clear its previous error when it should no longer report as an error.
	Errors() <-chan error
}

// RuntimeManager provides an interface to run and update the runtime.
type RuntimeManager interface {
	Runner

	// Update updates the current components model.
	Update(model component.Model)

	// PerformAction executes an action on a unit.
	PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error)

	// SubscribeAll provides an interface to watch for changes in all components.
	SubscribeAll(context.Context) *runtime.SubscriptionAll

	// PerformDiagnostics executes the diagnostic action for the provided units. If no units are provided then
	// it performs diagnostics for all current units.
	PerformDiagnostics(context.Context, ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic

	// PerformComponentDiagnostics executes the diagnostic action for the provided components. If no components are provided,
	// then it performs the diagnostics for all current units.
	PerformComponentDiagnostics(ctx context.Context, additionalMetrics []cproto.AdditionalDiagnosticRequest, req ...component.Component) ([]runtime.ComponentDiagnostic, error)
}

// HostInfoWatcher keeps the agent's host information up to date while it runs.
type HostInfoWatcher interface {
	// Run keeps the host information up to date until ctx is done.
	Run(ctx context.Context) error

	// Get returns the latest host information.
	Get(ctx context.Context) (hostinfo.Info, error)
}

// CPULimitController enforces the requested CPU limit and reports the state of the CPU cap.
type CPULimitController interface {
	// Run applies the requested CPU limit and returns when ctx is done.
	Run(ctx context.Context)

	// Set requests the CPU limit req. It does not wait.
	Set(req limits.CPULimit)

	// Snapshot returns the current state of the CPU cap.
	Snapshot() cpulimit.Snapshot

	// Updates returns a channel that receives the newest state of the CPU cap.
	Updates() <-chan cpulimit.Snapshot

	// Initialized returns a channel that is closed when components may start: the cap is off, confirmed or unsupported.
	Initialized() <-chan struct{}
}

// OTelManager provides an interface to run components and plain otel configurations in an otel collector.
type OTelManager interface {
	Runner

	// Update updates the current plain configuration for the otel collector and components.
	Update(*confmap.Conf, *monitoringCfg.MonitoringConfig, logp.Level, []component.Component)

	// WatchCollector returns a channel to watch for collector status updates.
	WatchCollector() <-chan *status.AggregateStatus

	// WatchComponents returns a channel to watch for component state updates.
	WatchComponents() <-chan []runtime.ComponentComponentState

	// MergedOtelConfig returns the merged Otel collector configuration, containing both the plain config and the
	// component config.
	MergedOtelConfig() *confmap.Conf

	// PerformDiagnostics executes the diagnostic action for the provided units. If no units are provided then
	// it performs diagnostics for all current units.
	PerformDiagnostics(context.Context, ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic

	// PerformComponentDiagnostics executes the diagnostic action for the provided components. If no components are provided,
	// then it performs the diagnostics for all current units.
	PerformComponentDiagnostics(ctx context.Context, additionalMetrics []cproto.AdditionalDiagnosticRequest, req ...component.Component) ([]runtime.ComponentDiagnostic, error)

	// PerformAction executes a Fleet action for the specified component and unit.
	PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error)
}

// ConfigChange provides an interface for receiving a new configuration.
//
// Ack must be called if the configuration change was accepted and Fail should be called if it fails to be accepted.
type ConfigChange interface {
	// Config returns the configuration for this change.
	Config() *config.Config

	// Ack marks the configuration change as accepted.
	Ack() error

	// Fail marks the configuration change as failed.
	Fail(err error)
}

// ErrorReporter provides an interface for any manager that is handled by the coordinator to report errors.
type ErrorReporter interface{}

// ConfigManager provides an interface to run and watch for configuration changes.
type ConfigManager interface {
	Runner

	// ActionErrors returns the error channel for actions.
	// May return errors for fleet managed agents.
	// Will always be empty for standalone agents.
	ActionErrors() <-chan error

	// Watch returns the chanel to watch for configuration changes.
	Watch() <-chan ConfigChange
}

// VarsManager provides an interface to run and watch for variable changes.
type VarsManager interface {
	Runner

	// DefaultProvider returns the default provider that the variable manager is configured to use.
	DefaultProvider() string

	// Observe instructs the variables to observe.
	Observe(context.Context, []string) ([]*transpiler.Vars, error)

	// Watch returns the chanel to watch for variable changes.
	Watch() <-chan []*transpiler.Vars
}

// minManagerShutdownTimeout is the minimum timeout used when no components are running.
const minManagerShutdownTimeout = 5 * time.Second

// managerShutdownTimeoutForComponents computes the manager shutdown timeout based on passed components.
// It returns the maximum stop timeout across all command components plus a buffer,
// capped at runtime.ProcessStopTimeout so the agent exits before external process
// managers (systemd, Kubernetes, etc.) forcibly kill it.
// Emits a warning log if a component's stop timeout exceeds runtime.ProcessStopTimeout.
func managerShutdownTimeoutForComponents(log *logger.Logger, components []component.Component) time.Duration {
	var maxTimeout time.Duration
	for _, comp := range components {
		if comp.InputSpec == nil || comp.InputSpec.Spec.Command == nil {
			continue
		}
		stopTimeout := comp.InputSpec.Spec.Command.Timeouts.Stop
		if stopTimeout > runtime.ProcessStopTimeout && log != nil {
			log.Warnf("component %s has stop timeout %s which exceeds the typical process manager limit of %s; "+
				"the agent may be terminated before the component fully shuts down",
				comp.ID, stopTimeout, runtime.ProcessStopTimeout)
		}
		if stopTimeout > maxTimeout {
			maxTimeout = stopTimeout
		}
	}
	if maxTimeout <= 0 {
		return minManagerShutdownTimeout
	}
	timeout := maxTimeout + runtime.ShutdownBuffer
	if timeout > runtime.ProcessStopTimeout {
		return runtime.ProcessStopTimeout
	}
	return timeout
}

type configReloader interface {
	Reload(*config.Config) error
}

// pendingManagerUpdate holds a deferred manager update along with the set of
// component IDs that must reach STOPPED before the update is applied. The
// apply function is called once all waited components have stopped.
type pendingManagerUpdate struct {
	apply   func()
	waiting map[string]bool
}

// transitionTimeout is the maximum time to wait for components to stop
// during a runtime transition before force-applying the deferred updates.
// This is the process runtime's ProcessStopTimeout plus a small buffer to
// allow the STOPPED state to propagate through the coordinator.
var transitionTimeout = runtime.ProcessStopTimeout + 3*time.Second

// cpuLimitStartTimeout is how long components may wait for the CPU cap before the agent reports FAILED.
const cpuLimitStartTimeout = 5 * time.Minute

// pendingRuntimeTransitions tracks deferred manager updates for components
// that are moving between the process and OTel runtimes. There is at most
// one pending update per direction.
type pendingRuntimeTransitions struct {
	toOTel    *pendingManagerUpdate // process components that must stop before OTel starts them
	toProcess *pendingManagerUpdate // OTel components that must stop before process starts them
	deadline  time.Time             // if transitions are not done by this time, force-apply them
}

// active returns true if any transitions are still in progress.
func (p *pendingRuntimeTransitions) active() bool {
	return p.toOTel != nil || p.toProcess != nil
}

// expired returns true if transitions are active and the deadline has passed.
func (p *pendingRuntimeTransitions) expired() bool {
	return p.active() && !p.deadline.IsZero() && time.Now().After(p.deadline)
}

// runtimeTransitionResult holds the results of detecting which components
// are moving between runtimes and the filtered models to send to each
// manager immediately (excluding transitioning components).
type runtimeTransitionResult struct {
	movingToOtel    map[string]bool
	movingToProcess map[string]bool

	currentRuntimeModel   component.Model
	currentOTelComponents []component.Component

	fullRuntimeModel   component.Model
	fullOTelComponents []component.Component
}

// Coordinator manages the entire state of the Elastic Agent.
//
// All configuration changes, update variables, and upgrade actions are managed and controlled by the coordinator.
type Coordinator struct {
	logger    *logger.Logger
	agentInfo info.Agent
	isManaged bool

	// hostInfo is the agent's shared host information. The Coordinator runs it.
	hostInfo HostInfoWatcher

	// cpuLimit enforces the CPU cap. When it is nil, no CPU cap is enforced or reported.
	cpuLimit CPULimitController
	// startGate delays non-exempt components until the CPU limit controller is initialized.
	startGate startGate

	initialCfg *configuration.Configuration
	currentCfg *configuration.Configuration
	specs      component.RuntimeSpecs
	fleetAcker acker.Acker

	reexecMgr  ReExecManager
	upgradeMgr UpgradeManager
	monitorMgr MonitorManager

	// canRestart reports whether a RESTART action can be performed (the process
	// is running under a system supervisor, so the re-execution is recovered). It
	// is a field so tests can override it; it defaults to reexec.CanRestart.
	// Unlike the upgrade path it does not require the installed layout, so DEB/RPM
	// agents can be restarted as well.
	canRestart func() bool

	monitoringServerReloader configReloader

	runtimeMgr RuntimeManager
	configMgr  ConfigManager
	varsMgr    VarsManager

	otelMgr OTelManager
	otelCfg *confmap.Conf

	caps      capabilities.Capabilities
	modifiers []component.ComponentsModifier

	// The current state of the Coordinator. This value and its subfields are
	// safe to read directly from within the main Coordinator goroutine.
	// Changes are also safe but must set the stateNeedsRefresh flag to ensure
	// an update is broadcast at the end of the current iteration (so it is
	// recommended to make changes via helper funtions like setCoordinatorState,
	// setFleetState, etc). Changes that need to broadcast immediately without
	// waiting for the end of the iteration can call stateRefresh() directly,
	// but this should be rare.
	//
	// state should never be directly read or written outside the Coordinator
	// goroutine. Callers who need to access or modify the state should use the
	// public accessors like State(), SetLogLevel(), etc.
	state            State
	stateBroadcaster *broadcaster.Broadcaster[State]

	// If you get a race detector error while accessing this field, it probably
	// means you're calling private Coordinator methods from outside the
	// Coordinator goroutine.
	stateNeedsRefresh bool

	// overrideState is used during the update process to report the overall
	// upgrade progress instead of the Coordinator's baseline internal state.
	overrideState *coordinatorOverrideState

	// overrideStateChan forwards override states from the publicly accessible
	// SetOverrideState helper to the Coordinator goroutine.
	overrideStateChan chan *coordinatorOverrideState

	// uninstallMu guards the in-flight uninstall bookkeeping below.
	uninstallMu sync.Mutex
	// uninstalling is true while a detached uninstaller has been spawned but has
	// not finished, and uninstallingActionID is the Fleet action ID it is handling
	// (empty for a non-Fleet uninstall). A successful uninstall removes the agent's
	// service and terminates this process, so at most one uninstall is ever in
	// flight; this lets Uninstall drop a redelivery of the SAME action (Fleet may
	// resend it because the success ack is delayed until the point of no return)
	// while rejecting a DIFFERENT concurrent action with an error so its handler
	// can acknowledge the failure. It is reset only if the uninstaller exits while
	// the agent is still installed (a pre-point-of-no-return failure), so a later
	// retry can proceed.
	uninstalling         bool
	uninstallingActionID string

	// upgradeDetailsChan forwards upgrade details from the publicly accessible
	// SetUpgradeDetails helper to the Coordinator goroutine.
	upgradeDetailsChan chan *details.Details

	// loglevelCh forwards log level changes from the public API (SetLogLevel)
	// to the run loop in Coordinator's main goroutine.
	logLevelCh chan logp.Level

	// managerChans collects the channels used to receive updates from the
	// various managers. Coordinator reads from all of them during the run loop.
	// Tests can safely override these before calling Coordinator.Run, or in
	// between calls to Coordinator.runLoopIteration when testing synchronously.
	// Tests can send to these channels to simulate manager updates.
	managerChans managerChans

	// Top-level errors reported by managers / actions. These will be folded
	// into the reported state before broadcasting -- State() will report
	// agentclient.Failed if one of these is set, even if the underlying
	// coordinator state is agentclient.Healthy.
	// Errors from the runtime manager report policy update failures and are
	// stored in runtimeUpdateErr below.
	configMgrErr error
	actionsErr   error
	varsMgrErr   error

	// Errors resulting from different possible failure modes when setting a
	// new policy. Right now there are three different stages where a policy
	// update can fail:
	// - in generateAST, converting the policy to an AST
	// - in process, converting the AST and vars into a full component model
	// - while applying the final component model in the runtime manager
	//   (reported asynchronously via the runtime manager error channel)
	//
	// The plan is to improve our preprocessing so we can always detect
	// failures immediately https://github.com/elastic/elastic-agent/issues/2887.
	// For now, we track three distinct errors for those three failure types,
	// and merge them into a readable error in generateReportableState.
	configErr         error
	componentModelErr error
	runtimeUpdateErr  error
	otelErr           error

	// The raw policy before spec lookup or variable substitution
	ast *transpiler.AST

	// The current variables
	vars []*transpiler.Vars

	// The policy after spec and variable substitution
	derivedConfig map[string]interface{}

	// renderCache reuses the rendered inputs of the previous refresh for the (input, vars)
	// pairs that did not change. It is reset whenever ast changes.
	renderCache *transpiler.RenderCache
	// expectedConfigCache reuses the unit configurations of the previous refresh for the
	// units whose configuration did not change.
	expectedConfigCache *component.ExpectedConfigCache

	// The final component model generated from ast and vars (this is the same
	// value that is sent to the runtime manager).
	componentModel []component.Component

	// pendingTransitions tracks deferred manager updates for components
	// moving between the process and OTel runtimes, one per direction.
	pendingTransitions pendingRuntimeTransitions

	// queuedModel holds a component model that arrived while runtime
	// transitions were still in progress. It is applied once all pending
	// transitions complete, ensuring old instances are fully stopped before
	// any new model is processed.
	queuedModel *component.Model

	// Protection section
	protection protection.Config

	// a sync channel that can be called by other components to check if the main coordinator
	// loop in runLoopIteration() is active and listening.
	// Should only be interacted with via CoordinatorActive() or runLoopIteration()
	heartbeatChan chan struct{}

	// if a component (mostly endpoint) has a new PID, we need to update
	// the monitoring components so they have a PID to monitor
	// however, if endpoint is in some kind of restart loop,
	// we could DOS the config system. Instead,
	// run a ticker that checks to see if we have a new PID.
	componentPIDTicker         *time.Ticker
	componentPidRequiresUpdate *atomic.Bool

	// Abstraction for diagnostics AddSecretMarkers function for testability
	secretMarkerFunc func(*logger.Logger, *config.Config) error

	// migrationProgressWg is used to block processing of incoming policies after enroll is done
	// incomming policies are blocked until we reboot so components receiving proxied MIGRATE action
	// are not confused
	migrationProgressWg sync.WaitGroup
}

// The channels Coordinator reads to receive updates from the various managers.
type managerChans struct {
	// runtimeManagerUpdate is not read-only because it is owned internally
	// and written to by watchRuntimeComponents in a helper goroutine after
	// receiving updates from the raw runtime manager channel.
	runtimeManagerUpdate chan runtime.ComponentComponentState
	runtimeManagerError  <-chan error

	configManagerUpdate <-chan ConfigChange
	configManagerError  <-chan error
	actionsError        <-chan error

	varsManagerUpdate <-chan []*transpiler.Vars
	varsManagerError  <-chan error

	otelManagerCollectorUpdate <-chan *status.AggregateStatus
	otelManagerComponentUpdate <-chan []runtime.ComponentComponentState
	otelManagerError           <-chan error

	upgradeMarkerUpdate <-chan upgrade.UpdateMarker

	cpuLimitUpdate <-chan cpulimit.Snapshot
}

// diffCheck is a container used by checkAndLogUpdate()
type diffCheck struct {
	inNew   bool
	inLast  bool
	updated bool
}

// UpdateStats reports the diff of a component update.
// This is primarily used as a log message, and exported in case it's needed elsewhere.
type UpdateStats struct {
	Components UpdateComponentChange `json:"components"`
	Outputs    UpdateComponentChange `json:"outputs"`
}

// UpdateComponentChange reports stats for changes to a particular part of a config.
type UpdateComponentChange struct {
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Updated []string `json:"updated,omitempty"`
	Count   int      `json:"count,omitempty"`
}

// New creates a new coordinator.
func New(
	logger *logger.Logger,
	cfg *configuration.Configuration,
	logLevel logp.Level,
	agentInfo info.Agent,
	specs component.RuntimeSpecs,
	reexecMgr ReExecManager,
	upgradeMgr UpgradeManager,
	runtimeMgr RuntimeManager,
	configMgr ConfigManager,
	varsMgr VarsManager,
	caps capabilities.Capabilities,
	monitorMgr MonitorManager,
	isManaged bool,
	otelMgr OTelManager,
	fleetAcker acker.Acker,
	initialUpgradeDetails *details.Details,
	hostInfo HostInfoWatcher,
	cpuLimit CPULimitController,
	modifiers ...component.ComponentsModifier,
) *Coordinator {
	var fleetState cproto.State
	var fleetMessage string
	if !isManaged {
		// default enum value is STARTING which is confusing for standalone
		fleetState = agentclient.Stopped
		fleetMessage = "Not enrolled into Fleet"
	}
	var cpuLimitState *cpulimit.Snapshot
	if cpuLimit != nil {
		snapshot := cpuLimit.Snapshot()
		cpuLimitState = &snapshot
	}
	state := State{
		State:          agentclient.Starting,
		Message:        "Starting",
		FleetState:     fleetState,
		FleetMessage:   fleetMessage,
		LogLevel:       logLevel,
		Tags:           agentInfo.GetTags(),
		UpgradeDetails: initialUpgradeDetails,
		CPULimit:       cpuLimitState,
	}
	c := &Coordinator{
		logger:     logger,
		initialCfg: cfg,
		currentCfg: cfg,
		agentInfo:  agentInfo,
		hostInfo:   hostInfo,
		cpuLimit:   cpuLimit,
		isManaged:  isManaged,
		specs:      specs,
		reexecMgr:  reexecMgr,
		upgradeMgr: upgradeMgr,
		monitorMgr: monitorMgr,
		runtimeMgr: runtimeMgr,
		configMgr:  configMgr,
		varsMgr:    varsMgr,
		otelMgr:    otelMgr,
		caps:       caps,
		modifiers:  modifiers,
		state:      state,
		// Note: the uses of a buffered input channel in our broadcaster (the
		// third parameter to broadcaster.New) means that it is possible for
		// immediately adjacent writes/reads not to match, e.g.:
		//
		//  stateBroadcaster.Set(newState)
		//  reportedState := stateBroadcaster.Get()  // may not match newState
		//
		// We accept this intentionally to make sure Coordinator itself blocks
		// as rarely as possible. Within Coordinator's goroutine, we can always
		// get the latest synchronized value by reading the state struct directly,
		// so this only affects external callers, and we accept that some of those
		// might be behind by a scheduler interrupt or so.
		//
		// If this ever changes and we decide we need absolute causal
		// synchronization in the subscriber API, just set the input buffer to 0.
		stateBroadcaster: broadcaster.New(state, 64, 32),

		logLevelCh:                 make(chan logp.Level),
		overrideStateChan:          make(chan *coordinatorOverrideState),
		upgradeDetailsChan:         make(chan *details.Details),
		heartbeatChan:              make(chan struct{}),
		componentPIDTicker:         time.NewTicker(time.Second * 30),
		componentPidRequiresUpdate: &atomic.Bool{},

		fleetAcker:       fleetAcker,
		secretMarkerFunc: diagnostics.AddSecretMarkers,
		canRestart:       reexec.CanRestart,

		renderCache:         transpiler.NewRenderCache(),
		expectedConfigCache: component.NewExpectedConfigCache(),
	}
	// Setup communication channels for any non-nil components. This pattern
	// lets us transparently accept nil managers / simulated events during
	// unit testing.
	if runtimeMgr != nil {
		// The runtime manager's update channel is a special case: unlike the
		// other channels, we create it directly instead of reading it from the
		// manager. Once Coordinator.runner starts, it calls watchRuntimeComponents
		// in a helper goroutine, which subscribes directly to the runtime manager.
		// It then scans and logs any changes before forwarding the update
		// unmodified to this channel to merge with Coordinator.state. This is just
		// to keep the work of scanning and logging the component changes off the
		// main Coordinator goroutine.
		// Tests want to simulate a component state update can send directly to
		// this channel, as long as they aren't specifically testing the logging
		// behavior in watchRuntimeComponents.
		c.managerChans.runtimeManagerUpdate = make(chan runtime.ComponentComponentState)
		c.managerChans.runtimeManagerError = runtimeMgr.Errors()
	}
	if configMgr != nil {
		c.managerChans.configManagerUpdate = configMgr.Watch()
		c.managerChans.configManagerError = configMgr.Errors()
		c.managerChans.actionsError = configMgr.ActionErrors()
	}
	if varsMgr != nil {
		c.managerChans.varsManagerUpdate = varsMgr.Watch()
		c.managerChans.varsManagerError = varsMgr.Errors()
	}
	if otelMgr != nil {
		// The otel manager sends updates to the watchRuntimeComponents function, which extracts component status
		// and forwards the rest to this channel.
		c.managerChans.otelManagerCollectorUpdate = otelMgr.WatchCollector()
		c.managerChans.otelManagerComponentUpdate = otelMgr.WatchComponents()
		c.managerChans.otelManagerError = otelMgr.Errors()
	}
	if upgradeMgr != nil && upgradeMgr.MarkerWatcher() != nil {
		c.managerChans.upgradeMarkerUpdate = upgradeMgr.MarkerWatcher().Watch()
	}
	if cpuLimit != nil {
		c.managerChans.cpuLimitUpdate = cpuLimit.Updates()
		c.startGate = newStartGate(cpuLimit.Initialized(), cpuLimitStartTimeout)
	}
	return c
}

// State returns the current state for the coordinator.
// Called by external goroutines.
func (c *Coordinator) State() State {
	return c.stateBroadcaster.Get()
}

// IsActive is a blocking method that waits for a channel response
// from the coordinator loop. This can be used to as a basic health check,
// as we'll timeout and return false if the coordinator run loop doesn't
// respond to our channel.
func (c *Coordinator) IsActive(timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	select {
	case <-c.heartbeatChan:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *Coordinator) RegisterMonitoringServer(s configReloader) {
	c.monitoringServerReloader = s
}

// StateSubscribe returns a channel that reports changes in Coordinator state.
//
// bufferLen specifies how many state changes should be queued in addition to
// the most recent one. If bufferLen is 0, reads on the channel always return
// the current state. Otherwise, multiple changes that occur between reads
// will accumulate up to bufferLen. If the most recent state has already been
// read, reads on the channel will block until the next state change.
//
// The returned channel always returns at least one value, and will keep
// returning changes until its context is cancelled or the Coordinator shuts
// down. After Coordinator shutdown, the channel will continue returning
// pending changes until the subscriber reads the final one, when the channel
// will be closed. On context cancel, the channel is closed immediately.
//
// This is safe to call from external goroutines, and subscriber behavior can
// never block Coordinator -- see the broadcaster package for detailed
// performance guarantees.
func (c *Coordinator) StateSubscribe(ctx context.Context, bufferLen int) chan State {
	return c.stateBroadcaster.Subscribe(ctx, bufferLen)
}

// Disabled for 8.8.0 release in order to limit the surface
// https://github.com/elastic/security-team/issues/6501

// Protection returns the current agent protection configuration
// This is needed to be able to access the protection configuration for actions validation
func (c *Coordinator) Protection() protection.Config {
	return c.protection
}

// setProtection sets protection configuration
func (c *Coordinator) setProtection(protectionConfig protection.Config) {
	c.protection = protectionConfig
}

// ReExec performs the re-execution.
// Called from external goroutines.
func (c *Coordinator) ReExec(callback reexec.ShutdownCallbackFn, argOverrides ...string) {
	// override the overall state to stopping until the re-execution is complete
	c.SetOverrideState(agentclient.Stopping, "Re-executing")
	c.reexecMgr.ReExec(callback, argOverrides...)
}

// Restart re-executes the agent to fulfil a RESTART action. It reuses the same
// re-exec machinery as an upgrade, but performs no upgrade steps (no download,
// marker, or version change). Unlike an upgrade it does not require the
// installed layout: it only requires that a re-execution will be recovered
// (canRestart), so DEB/RPM agents running under a supervisor can be restarted.
// The action is not acknowledged here; it is acknowledged on the next startup
// by the managed config manager.
// Called from external goroutines.
func (c *Coordinator) Restart(_ context.Context, _ *fleetapi.ActionRestart) error {
	// Containers are excluded even though canRestart would otherwise be satisfied:
	// the agent runs under an init process (for example tini) so it appears to be
	// under a supervisor, but a container's lifecycle is owned by its orchestrator,
	// not a Fleet RESTART action. This mirrors the Uninstall/Migrate handling.
	if c.isContainerizedEnvironment() {
		return ErrContainerNotSupported
	}
	if !c.canRestart() {
		return ErrNotRestartable
	}

	// ReExec sets the override state to Stopping and performs the re-execution.
	c.ReExec(nil)
	return nil
}

// uninstallCmd is overridable in tests so Uninstall can be exercised without
// actually spawning a process. It builds a detached command that runs the
// uninstall sub-command from the given executable.
var uninstallCmd = func(executable string, args ...string) *exec.Cmd {
	return upgrade.InvokeCmdWithArgs(executable, args...)
}

// uninstallHasRoot reports whether the current process has the
// administrator/root privileges required to uninstall. It is a var so tests can
// override it; it defaults to utils.HasRoot.
var uninstallHasRoot = utils.HasRoot

// uninstallReapTimeout bounds how long the reaping goroutine waits for the
// detached uninstaller to finish. On a successful uninstall the agent's service
// is removed and this process is terminated before the timeout; the bound only
// matters if the child neither finishes nor removes the service (e.g. it hangs),
// in which case the agent must not report Stopping forever. It is a var so tests
// can shorten it.
var uninstallReapTimeout = 10 * time.Minute

// Uninstall fulfils an UNINSTALL action by spawning a detached process that runs
// the uninstall sub-command. The uninstall cannot run in-process: it stops (and
// removes) the agent service, which would kill this process mid-operation, so
// the detached process is created in its own session/process group to outlive
// the agent.
//
// The action is NOT acknowledged here. The detached uninstaller acknowledges it
// to Fleet at the point of no return, and acknowledges a failure if the
// uninstall fails before that point (see install.Uninstall). Uninstalling is
// only possible for an installed agent running under the service supervisor
// (not interactively) with root/administrator privileges, and is unsupported in
// containers. When those preconditions are not met an error is returned so the
// handler can acknowledge the failure to Fleet rather than spawning an
// uninstaller that would fail silently.
// Called from external goroutines.
func (c *Coordinator) Uninstall(_ context.Context, action *fleetapi.ActionUninstall) error {
	if c.isContainerizedEnvironment() {
		return ErrContainerNotSupported
	}
	if !paths.RunningInstalled() {
		return ErrNotUninstallable
	}
	// An unprivileged agent's service runs as a non-root user and cannot remove
	// its own service, so it cannot uninstall itself. Fail explicitly instead of
	// spawning an uninstaller that would exit before it could ack.
	hasRoot, err := uninstallHasRoot()
	if err != nil {
		return fmt.Errorf("failed to determine privileges for uninstall: %w", err)
	}
	if !hasRoot {
		return ErrUninstallRequiresRoot
	}
	// The uninstall removes the agent's service, which only makes sense when this
	// process is the one running under that service supervisor. An installed agent
	// started interactively (service stopped) passes RunningInstalled but is not
	// supervised; uninstalling it would remove the installation while this
	// foreground process keeps running. canRestart (supervised execution) gates
	// that out, matching the uninstallable capability the agent advertises.
	if !c.canRestart() {
		return ErrNotUninstallable
	}

	actionID := ""
	if action != nil {
		actionID = action.ActionID
	}

	// Guard against spawning more than one detached uninstaller. The detached
	// process delays its success ack until the point of no return, so Fleet can
	// redeliver the action (which is no longer in the scheduled-action queue once
	// dequeued) before the ack is observed. A redelivery of the SAME action is
	// dropped (returning nil so the handler does not fail-ack it; the in-flight
	// uninstaller owns the acknowledgement). A DIFFERENT action received while one
	// is in flight is rejected with an error so its handler acknowledges the
	// failure instead of leaving it silently pending after the agent is removed.
	c.uninstallMu.Lock()
	if c.uninstalling {
		inflightID := c.uninstallingActionID
		c.uninstallMu.Unlock()
		if inflightID == actionID {
			c.logger.Infow("Uninstall already in progress, ignoring duplicate action",
				"action.id", actionID)
			return nil
		}
		return fmt.Errorf("another uninstall (action %q) is already in progress; refusing action %q", inflightID, actionID)
	}
	c.uninstalling = true
	c.uninstallingActionID = actionID
	c.uninstallMu.Unlock()

	// clearInFlight clears the in-flight marker so a later attempt can retry. It is
	// called on every failure path before the point of no return; on the success
	// path the agent's service is removed and this process terminates, so the
	// marker simply disappears with it.
	clearInFlight := func() {
		c.uninstallMu.Lock()
		c.uninstalling = false
		c.uninstallingActionID = ""
		c.uninstallMu.Unlock()
	}

	executable, err := os.Executable()
	if err != nil {
		clearInFlight()
		return fmt.Errorf("failed to resolve agent executable for uninstall: %w", err)
	}

	// Forward the agent's paths and selected config file as ABSOLUTE paths. The
	// child runs from a different working directory (set below), so a relative
	// --path.home, --path.config, or --config would misdirect the install marker,
	// state, fleet.enc, and vault lookups to the temp dir and prevent the
	// uninstaller from loading its configuration or acknowledging the action. An
	// agent started with --config custom.yml must also not fall back to the
	// default elastic-agent.yml.
	homePath, err := filepath.Abs(paths.Top())
	if err != nil {
		clearInFlight()
		return fmt.Errorf("failed to resolve home path for uninstall: %w", err)
	}
	configPath, err := filepath.Abs(paths.Config())
	if err != nil {
		clearInFlight()
		return fmt.Errorf("failed to resolve config path for uninstall: %w", err)
	}
	configFile, err := filepath.Abs(paths.ConfigFile())
	if err != nil {
		clearInFlight()
		return fmt.Errorf("failed to resolve config file path for uninstall: %w", err)
	}

	args := []string{
		"uninstall",
		"--force",
		"--path.home", homePath,
		"--path.config", configPath,
		"--config", configFile,
	}
	// Forward the installation namespace so the detached uninstaller targets this
	// agent's service and paths when it was installed into a non-default namespace
	// (--develop or --namespace). --path.home lets the child auto-detect the
	// namespace from the install directory name, but forwarding it explicitly
	// keeps the uninstaller from ever falling back to the primary agent's service.
	if ns := paths.InstallNamespace(); ns != "" {
		args = append(args, "--namespace", ns)
	}
	if actionID != "" {
		args = append(args, "--"+UninstallFleetAckActionIDFlag, actionID)
	}
	// No --uninstall-token is passed: a tamper-protected (Elastic Defend) agent
	// is uninstalled by handling the preceding UNENROLL action, which removes
	// Endpoint. By the time the UNINSTALL action runs Endpoint is already gone,
	// so the uninstaller does not need the token to remove it.

	cmd := uninstallCmd(executable, args...)
	// The uninstall sub-command refuses to run from within the install
	// directory on Windows, so run the detached process from elsewhere.
	cmd.Dir = os.TempDir()

	// Reflect the imminent shutdown in the reported state.
	c.SetOverrideState(agentclient.Stopping, "Uninstalling")

	if err := cmd.Start(); err != nil {
		c.ClearOverrideState()
		clearInFlight()
		return fmt.Errorf("failed to start uninstall process: %w", err)
	}

	c.logger.Infow("Uninstall process started",
		"uninstall.process.pid", cmd.Process.Pid,
		"agent.process.pid", os.Getpid())

	// A successful uninstall stops the agent's service, which terminates this
	// process; this goroutine then dies with it. If the uninstaller instead exits
	// while the agent is still installed (an uninstall failure before the service
	// is stopped), reap it to avoid a zombie and clear the Stopping override so
	// the agent does not report Stopping indefinitely after it recovers. If it
	// neither finishes nor removes the service within uninstallReapTimeout (e.g.
	// it hangs), stop waiting and clear the state so the agent recovers and a
	// redelivery can retry.
	go func() {
		waitErr := make(chan error, 1)
		go func() {
			waitErr <- cmd.Wait()
		}()

		// handleExit runs once the child has exited. RunningInstalled only checks
		// the install marker, so it is a coarse signal: it stays true for an
		// uninstall that failed before removing anything and for a partial failure
		// that left the marker behind. In all those cases the uninstall did not
		// complete; the failure is communicated to Fleet by the detached
		// uninstaller (it acks the action with the error before the point of no
		// return) and detailed in the collectable uninstall.log, and the child's
		// exit status is logged here too. The in-flight guard is released only here
		// (after the child has exited), never while it is still alive, so a
		// redelivery cannot start a second, concurrent uninstaller that would race
		// this one and send a conflicting acknowledgement.
		handleExit := func(exitErr error, clearOverride bool) {
			if paths.RunningInstalled() {
				c.logger.Warnw("Uninstall process exited but the agent is still installed; the uninstall did not complete",
					"uninstall.process.pid", cmd.Process.Pid,
					"uninstall.process.error", exitErr)
				if clearOverride {
					c.ClearOverrideState()
				}
			}
			clearInFlight()
		}

		select {
		case exitErr := <-waitErr:
			handleExit(exitErr, true)
		case <-time.After(uninstallReapTimeout):
			// The detached uninstaller is still running after the timeout. Stop
			// reporting Stopping so the agent does not appear stuck forever, but
			// keep the in-flight guard: the child is still alive and owns the
			// action, so a redelivery must not start a second uninstaller. Keep
			// waiting below to release the guard once the child actually exits.
			c.logger.Warnw("Uninstall process still running after the timeout; clearing Stopping state but keeping the in-flight guard until it exits",
				"uninstall.process.pid", cmd.Process.Pid,
				"timeout", uninstallReapTimeout)
			c.ClearOverrideState()
			handleExit(<-waitErr, false)
		}
	}()

	return nil
}

// Migrate migrates agent to a new cluster and ACKs success to the old one.
// In case of failure no ack is performed and error is returned.
func (c *Coordinator) Migrate(
	ctx context.Context,
	action *fleetapi.ActionMigrate,
	backoffFactory func(done <-chan struct{}) backoff.Backoff,
	notifyFn func(context.Context, *fleetapi.ActionMigrate) error,
) error {
	if c.isContainerizedEnvironment() {
		return ErrContainerNotSupported
	}
	if !c.isManaged {
		return ErrNotManaged
	}

	// check if agent is FS, fail if so
	if c.isFleetServer() {
		return ErrFleetServer
	}

	// Build enrollment options solely from the migration action.
	// The source cluster's configuration is not inherited — fields not provided
	// in the action fall back to system defaults (e.g., OS trust store for TLS).
	options, err := enroll.OptionsFromMigrateAction(action)
	if err != nil {
		return fmt.Errorf("failed to build options from migrate action: %w", err)
	}

	// Original options are only needed for unenrolling from the source cluster later.
	originalOptions, err := computeEnrollOptions(ctx, paths.ConfigFile(), paths.AgentConfigFile())
	if err != nil {
		return fmt.Errorf("failed to compute enroll options: %w", err)
	}

	persistentConfig, err := enroll.LoadPersistentConfig(paths.ConfigFile())
	if err != nil {
		return err
	}

	newRemoteConfig, err := options.RemoteConfig(true)
	if err != nil {
		return fmt.Errorf("failed to construct new remote config: %w", err)
	}
	newFleetClient, err := fleetapiClient.NewAuthWithConfig(
		c.logger, options.EnrollAPIKey, newRemoteConfig)
	if err != nil {
		return fmt.Errorf("failed to create new fleet client: %w", err)
	}

	// Target is checked prior to enroll
	if err := fleetapiClient.CheckRemote(ctx, c.logger, newFleetClient); err != nil {
		return err
	}

	// Backing up config
	if err := backupConfig(); err != nil {
		return err
	}

	encStore, err := storage.NewEncryptedDiskStore(ctx, paths.AgentConfigFile())
	if err != nil {
		return fmt.Errorf("failed to create encrypted disk store: %w", err)
	}
	store := storage.NewReplaceOnSuccessStore(
		paths.ConfigFile(),
		info.DefaultAgentFleetConfig,
		encStore,
	)

	// Agent enrolls to target cluster
	err = enroll.EnrollWithBackoff(ctx, c.logger,
		persistentConfig,
		enrollDelay,
		options,
		store,
		backoffFactory,
		3, // try enrollment for 3 times and fail
	)
	if err != nil {
		restoreErr := RestoreConfig()
		return errors.Join(fmt.Errorf("failed to enroll: %w", err), restoreErr)
	}

	// lock processing of new config before notifying components
	// hold lock until notification failure or reexec
	c.migrationProgressWg.Add(1)
	if notifyFn != nil {
		// notify before completing migration
		// components such endpoint are crucial to work even though it's on stale cluster
		// error on component side is returned as part of Action response
		if err := notifyFn(ctx, action); err != nil {
			restoreErr := RestoreConfig()

			// in case of failure no need to lock processing
			// safe to forward policy from source cluster
			c.migrationProgressWg.Done()

			return errors.Join(fmt.Errorf("failed to notify components: %w", err), restoreErr)
		}
	}

	// ACK success to source fleet server
	if err := c.ackMigration(ctx, action, c.fleetAcker); err != nil {
		c.logger.Warnf("failed to ACK success: %v", err)
	}

	if err := cleanBackupConfig(); err != nil {
		// when backup is present, it will be restored on next start.
		// do not ack success
		return fmt.Errorf("failed to clean backup config: %w", err)
	}

	c.bestEffortUnenroll(ctx, originalOptions)

	return nil
}

func (c *Coordinator) bestEffortUnenroll(ctx context.Context, originalOptions enroll.EnrollOptions) {
	originalRemoteConfig, err := originalOptions.RemoteConfig(false)
	if err != nil {
		c.logger.Warnf("failed to construct original remote config: %v", err)
		return
	}

	originalClient, err := fleetapiClient.NewAuthWithConfig(
		c.logger, originalOptions.EnrollAPIKey, originalRemoteConfig)
	if err != nil {
		c.logger.Warnf("failed to create original fleet client: %v", err)
		return
	}

	// Best effort: call unenroll on source cluster once done
	if err := c.unenroll(ctx, originalClient); err != nil {
		c.logger.Warnf("failed to unenroll from original cluster: %v", err)
		return
	}
}

type upgradeOpts struct {
	skipVerifyOverride bool
	skipDefaultPgp     bool
	pgpBytes           []string
	upgradeOpts        []upgrade.Option
	rollback           bool
}

type UpgradeOpt func(*upgradeOpts)

func WithSkipVerifyOverride(skipVerifyOverride bool) UpgradeOpt {
	return func(opts *upgradeOpts) {
		opts.skipVerifyOverride = skipVerifyOverride
	}
}

func WithSkipDefaultPgp(skipDefaultPgp bool) UpgradeOpt {
	return func(opts *upgradeOpts) {
		opts.skipDefaultPgp = skipDefaultPgp
	}
}

func WithPgpBytes(pgpBytes []string) UpgradeOpt {
	return func(opts *upgradeOpts) {
		opts.pgpBytes = pgpBytes
	}
}

func WithPreUpgradeCallback(preUpgradeCallback func(ctx context.Context, log *logger.Logger, action *fleetapi.ActionUpgrade) error) UpgradeOpt {
	return func(opts *upgradeOpts) {
		opts.upgradeOpts = append(opts.upgradeOpts, upgrade.WithPreSymlinkCallback(preUpgradeCallback))
	}
}

func WithRollback(rollback bool) UpgradeOpt {
	return func(opts *upgradeOpts) {
		opts.rollback = rollback
	}
}

// Upgrade runs the upgrade process.
// Called from external goroutines.
func (c *Coordinator) Upgrade(ctx context.Context, version string, sources []string, action *fleetapi.ActionUpgrade, opts ...UpgradeOpt) error {
	var uOpts upgradeOpts
	for _, opt := range opts {
		opt(&uOpts)
	}

	// A previous upgrade may be cancelled and needs some time to
	// run the callback to clear the state
	var err error
	for i := 0; i < 5; i++ {
		s := c.State()
		// if we are not already upgrading or if the incoming is a rollback request while the watcher is running, we can continue processing
		if s.State != agentclient.Upgrading || (uOpts.rollback && s.UpgradeDetails != nil && s.UpgradeDetails.State == details.StateWatching) {
			err = nil
			break
		}
		err = ErrUpgradeInProgress
		time.Sleep(1 * time.Second)
	}
	if err != nil {
		return err
	}

	// override the overall state to upgrading until the re-execution is complete
	c.SetOverrideState(agentclient.Upgrading, fmt.Sprintf("Upgrading to version %s", version))

	// initialize upgrade details
	actionID := ""
	if action != nil {
		actionID = action.ActionID
	}
	det := details.NewDetails(version, details.StateRequested, actionID)
	det.RegisterObserver(c.SetUpgradeDetails)

	// Detect replayed rollback actions: if this is a rollback request and the
	// agent is already running the target version, the rollback was already
	// performed. Ack the action and return without processing.
	// Upgrade details are not set at this point so the checkin will not send any,
	// indicating a successful rollback.
	// This can happen when the rolled-back agent starts with an ackToken from
	// before the rollback action was received and Fleet Server re-sends it.
	if uOpts.rollback && release.VersionWithSnapshot() == version {
		c.logger.Infow(
			"Received a rollback action targeting the current version, "+
				"likely a replayed action; acking without processing",
			"action_id", actionID,
			"version", version,
		)
		c.ClearOverrideState()
		det.SetState(details.StateRollback)
		if action != nil {
			return c.upgradeMgr.AckAction(ctx, c.fleetAcker, action)
		}
		return nil
	}

	// early check outside of upgrader before overriding the state
	if !c.upgradeMgr.Upgradeable() {
		c.ClearOverrideState()
		det.Fail(ErrNotUpgradable)
		return ErrNotUpgradable
	}

	// early check capabilities to ensure this upgrade actions is allowed
	if c.caps != nil {
		if !c.caps.AllowUpgrade(version, sources) {
			c.ClearOverrideState()
			det.Fail(ErrNotUpgradable)
			return ErrNotUpgradable
		}
		sources = c.caps.FilterUpgradeSources(version, sources)
	}

	cb, err := c.upgradeMgr.Upgrade(ctx, version, uOpts.rollback, sources, action, det, uOpts.skipVerifyOverride, uOpts.skipDefaultPgp, uOpts.pgpBytes, uOpts.upgradeOpts...)
	if err != nil {
		c.ClearOverrideState()
		if errors.Is(err, upgrade.ErrUpgradeSameVersion) {
			// Set upgrade state to completed so update no longer shows in-progress.
			det.SetState(details.StateCompleted)
			return c.upgradeMgr.AckAction(ctx, c.fleetAcker, action)
		}

		c.logger.Errorw("upgrade failed", "error", logp.Error(err))
		// If DiskSpaceLowError is in the error chain, we want to set the error
		// to it so that the error message is clear.
		var diskSpaceLowErr upgradeErrors.DiskSpaceLowError
		if errors.As(err, &diskSpaceLowErr) {
			err = diskSpaceLowErr
		}

		// MarkUpgradeFailed updates det in-memory and, when an upgrade marker
		// is present on disk (i.e. the failure happened after markUpgrade ran),
		// persists state=Failed so the watcher started on next boot recognizes
		// the upgrade as terminal and skips the grace-period watch instead of
		// treating it as an in-progress upgrade. Returns an error only when a
		// marker is present but cannot be loaded or written; absent markers are
		// a no-op.
		if mErr := upgrade.MarkUpgradeFailed(paths.Data(), det, err); mErr != nil {
			c.logger.Warnw("failed to persist failed-state marker; reconcile deferred to next boot",
				"error.message", mErr.Error())
		}
		return err
	}

	if cb != nil {
		det.SetState(details.StateRestarting)
		c.ReExec(cb)
	}

	if uOpts.rollback {
		// Ack the rollback action, since there's no restart callback returned, this is still run
		return c.upgradeMgr.AckAction(ctx, c.fleetAcker, action)
	}

	return nil
}

func (c *Coordinator) logUpgradeDetails(details *details.Details) {
	c.logger.Infow("updated upgrade details", "upgrade_details", details)
}

// AckUpgrade is the method used on startup to ack a previously successful upgrade action.
// Called from external goroutines.
func (c *Coordinator) AckUpgrade(ctx context.Context, acker acker.Acker) error {
	return c.upgradeMgr.Ack(ctx, acker)
}

// PerformAction executes an action on a unit.
// Called from external goroutines.
func (c *Coordinator) PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error) {
	if comp.RuntimeManager == component.OtelRuntimeManager {
		return c.otelMgr.PerformAction(ctx, comp, unit, name, params)
	}
	return c.runtimeMgr.PerformAction(ctx, comp, unit, name, params)
}

// PerformDiagnostics executes the diagnostic action for the provided units. If no units are provided then
// it performs diagnostics for all current units.
// Called from external goroutines.
func (c *Coordinator) PerformDiagnostics(ctx context.Context, req ...runtime.ComponentUnitDiagnosticRequest) []runtime.ComponentUnitDiagnostic {
	var diags []runtime.ComponentUnitDiagnostic
	runtimeDiags := c.runtimeMgr.PerformDiagnostics(ctx, req...)
	diags = append(diags, runtimeDiags...)
	otelDiags := c.otelMgr.PerformDiagnostics(ctx, req...)
	diags = append(diags, otelDiags...)
	return diags
}

// PerformComponentDiagnostics executes the diagnostic action for the provided components.
func (c *Coordinator) PerformComponentDiagnostics(ctx context.Context, additionalMetrics []cproto.AdditionalDiagnosticRequest, req ...component.Component) ([]runtime.ComponentDiagnostic, error) {
	var diags []runtime.ComponentDiagnostic
	runtimeDiags, runtimeErr := c.runtimeMgr.PerformComponentDiagnostics(ctx, additionalMetrics, req...)
	if runtimeErr != nil {
		runtimeErr = fmt.Errorf("runtime diagnostics failed: %w", runtimeErr)
	}
	diags = append(diags, runtimeDiags...)
	otelDiags, otelErr := c.otelMgr.PerformComponentDiagnostics(ctx, additionalMetrics, req...)
	if otelErr != nil {
		otelErr = fmt.Errorf("otel diagnostics failed: %w", otelErr)
	}
	diags = append(diags, otelDiags...)
	err := errors.Join(runtimeErr, otelErr)
	return diags, err
}

// SetLogLevel changes the entire log level for the running Elastic Agent.
// Called from external goroutines.
func (c *Coordinator) SetLogLevel(ctx context.Context, lvl *logp.Level) error {
	if lvl == nil {
		return fmt.Errorf("logp.Level passed to Coordinator.SetLogLevel() must be not nil")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.logLevelCh <- *lvl:
		// set global once the level change has been taken by the channel
		logger.SetLevel(*lvl)
		return nil
	}
}

// watchRuntimeComponents listens for state updates from the runtime
// manager, logs them, and forwards them to CoordinatorState.
// Runs in its own goroutine created in Coordinator.Run.
func (c *Coordinator) watchRuntimeComponents(
	ctx context.Context,
	runtimeComponentStates <-chan runtime.ComponentComponentState,
	otelComponentStates <-chan []runtime.ComponentComponentState,
) {
	// We need to track otel component state separately because otel components may not always get a STOPPED status
	// If we receive an otel status without the state of a component we're tracking, we need to emit a fake STOPPED
	// status for it. Process component states should not be affected by this logic.
	state := make(map[string]runtime.ComponentState)

	for {
		var componentStates []runtime.ComponentComponentState
		select {
		case <-ctx.Done():
			return
		case componentState := <-runtimeComponentStates:
			componentStates = append(componentStates, componentState)
		case componentStates = <-otelComponentStates:
		}
		for _, componentState := range componentStates {
			logComponentStateChange(c.logger, state, &componentState)
			// Forward the final changes back to Coordinator, unless our context
			// has ended.
			select {
			case c.managerChans.runtimeManagerUpdate <- componentState:
			case <-ctx.Done():
				return
			}
		}
	}
}

// ensureComponentWorkDirs ensures the component working directories exist for current components. This method is
// idempotent.
func (c *Coordinator) ensureComponentWorkDirs() error {
	for _, comp := range c.componentModel {
		c.logger.Debugf("Ensuring a working directory exists for component: %s", comp.ID)
		err := comp.PrepareWorkDir(paths.Run())
		if err != nil {
			return fmt.Errorf("preparing a working directory for component %s failed: %w", comp.ID, err)
		}
	}
	return nil
}

// logComponentStateChange emits a log message based on the new component state.
func logComponentStateChange(
	logger *logger.Logger,
	coordinatorState map[string]runtime.ComponentState,
	componentState *runtime.ComponentComponentState) {
	oldState, ok := coordinatorState[componentState.Component.ID]
	if !ok {
		componentLog := coordinatorComponentLog{
			ID:    componentState.Component.ID,
			State: componentState.State.State.String(),
		}
		logMessage := fmt.Sprintf("Spawned new component %s: %s",
			componentState.Component.ID,
			componentState.State.Message)
		logBasedOnState(logger, componentState.State.State, logMessage, "component", componentLog)
		for ui, us := range componentState.State.Units {
			unitLog := coordinatorUnitLog{
				ID:    ui.UnitID,
				Type:  ui.UnitType.String(),
				State: us.State.String(),
			}
			unitLogMessage := fmt.Sprintf("Spawned new unit %s: %s", ui.UnitID, us.Message)
			logBasedOnState(logger, us.State, unitLogMessage, "component", componentLog, "unit", unitLog)
		}
	} else {
		componentLog := coordinatorComponentLog{
			ID:    componentState.Component.ID,
			State: componentState.State.State.String(),
		}
		if oldState.State != componentState.State.State {
			cl := coordinatorComponentLog{
				ID:       componentState.Component.ID,
				State:    componentState.State.State.String(),
				OldState: oldState.State.String(),
			}
			logBasedOnState(logger, componentState.State.State,
				fmt.Sprintf("Component state changed %s (%s->%s): %s",
					componentState.Component.ID, oldState.State.String(),
					componentState.State.State.String(),
					componentState.State.Message),
				"component", cl)
		}
		for ui, us := range componentState.State.Units {
			oldUS, ok := oldState.Units[ui]
			if !ok {
				unitLog := coordinatorUnitLog{
					ID:    ui.UnitID,
					Type:  ui.UnitType.String(),
					State: us.State.String(),
				}
				logBasedOnState(logger, us.State, fmt.Sprintf("Spawned new unit %s: %s", ui.UnitID, us.Message), "component", componentLog, "unit", unitLog)
			} else if oldUS.State != us.State {
				unitLog := coordinatorUnitLog{
					ID:       ui.UnitID,
					Type:     ui.UnitType.String(),
					State:    us.State.String(),
					OldState: oldUS.State.String(),
				}
				logBasedOnState(logger, us.State, fmt.Sprintf("Unit state changed %s (%s->%s): %s", ui.UnitID, oldUS.State.String(), us.State.String(), us.Message), "component", componentLog, "unit", unitLog)
			}
		}
	}
	coordinatorState[componentState.Component.ID] = componentState.State
	if componentState.State.State == client.UnitStateStopped {
		delete(coordinatorState, componentState.Component.ID)
	}
}

// Run runs the Coordinator. Must be called on the Coordinator's main goroutine.
//
// The RuntimeManager, ConfigManager and VarsManager that is passed into NewCoordinator are also ran and lifecycle controlled by the Run.
//
// If any of the three managers fail, the Coordinator will shut down and
// Run will return an error.
func (c *Coordinator) Run(ctx context.Context) error {
	// log all changes in the state of the runtime and update the coordinator state
	watchCtx, watchCanceller := context.WithCancel(ctx)
	defer watchCanceller()

	var subChan <-chan runtime.ComponentComponentState
	var otelChan <-chan []runtime.ComponentComponentState
	// A real Coordinator will always have a runtime manager, but unit tests
	// may not initialize all managers -- in that case we leave subChan nil,
	// and just idle until Coordinator shuts down.
	if c.runtimeMgr != nil {
		subChan = c.runtimeMgr.SubscribeAll(ctx).Ch()
	}
	if c.otelMgr != nil {
		otelChan = c.otelMgr.WatchComponents()
	}
	go c.watchRuntimeComponents(watchCtx, subChan, otelChan)

	// Close the state broadcaster on finish, but leave it running in the
	// background until all subscribers have read the final values or their
	// context ends, so test listeners and such can collect Coordinator's
	// shutdown state.
	defer close(c.stateBroadcaster.InputChan)

	if c.varsMgr != nil {
		c.setCoordinatorState(agentclient.Starting, "Waiting for initial configuration and composable variables")
	} else {
		// vars not initialized, go directly to running
		c.setCoordinatorState(agentclient.Healthy, "Running")
	}

	// The usual state refresh happens in the main run loop in Coordinator.runner,
	// so before/after the runner call we need to trigger state change broadcasts
	// manually with refreshState.
	c.refreshState()

	err := c.runner(ctx)

	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		c.setCoordinatorState(agentclient.Stopped, "Requested to be stopped")
		c.setFleetState(agentclient.Stopped, "Requested to be stopped")
	} else {
		var message string
		if err != nil {
			message = fmt.Sprintf("Fatal coordinator error: %v", err.Error())
		} else {
			// runner should always return a non-nil error, but if it doesn't,
			// report it.
			message = "Coordinator terminated with unknown error (runner returned nil)"
		}
		c.setCoordinatorState(agentclient.Failed, message)
		c.setFleetState(agentclient.Stopped, message)
	}
	// Broadcast the final state in case anyone is still listening
	c.refreshState()

	return err
}

// ecsMetadata returns the agent's ECS metadata, with the host information from the shared watcher.
// Called by external goroutines.
func (c *Coordinator) ecsMetadata(ctx context.Context) (*ecsmeta.ECSMeta, error) {
	if c.hostInfo == nil {
		return nil, errors.New("host information isn't available")
	}
	host, err := c.hostInfo.Get(ctx)
	if err != nil {
		return nil, err
	}
	return info.NewECSMetadata(c.agentInfo, host), nil
}

// DiagnosticHooks returns diagnostic hooks that can be connected to the control server to provide diagnostic
// information about the state of the Elastic Agent.
// Called by external goroutines.
func (c *Coordinator) DiagnosticHooks() diagnostics.Hooks {
	hooks := diagnostics.Hooks{
		{
			Name:        "agent-info",
			Filename:    "agent-info.yaml",
			Description: "current state of the agent information of the running Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(ctx context.Context) []byte {
				meta, err := c.ecsMetadata(ctx)
				if err != nil {
					c.logger.Errorw("Error getting ECS metadata", "error.message", err)
				}

				output := struct {
					Headers          map[string]string `yaml:"headers"`
					LogLevelRuntime  string            `yaml:"log_level"`
					LogLevelPolicy   string            `yaml:"log_level_policy"`
					LogLevelOverride string            `yaml:"log_level_override"`
					Tags             []string          `yaml:"tags,omitempty"`
					Metadata         *ecsmeta.ECSMeta  `yaml:"metadata"`
				}{
					Headers:          c.agentInfo.Headers(),
					LogLevelRuntime:  c.agentInfo.GetLogLevelRuntime(),
					LogLevelPolicy:   c.agentInfo.GetLogLevelPolicy(),
					LogLevelOverride: c.agentInfo.GetLogLevelOverride(),
					Tags:             c.State().Tags,
					Metadata:         meta,
				}
				o, err := yaml.Marshal(output)
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "local-config",
			Filename:    "local-config.yaml",
			Description: "current local configuration of the running Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				if c.initialCfg == nil {
					return []byte("error: failed no local configuration")
				}
				o, err := yaml.Marshal(c.initialCfg)
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "pre-config",
			Filename:    "pre-config.yaml",
			Description: "current pre-configuration of the running Elastic Agent before variable substitution",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				if c.ast == nil {
					return []byte("error: failed no configuration by the coordinator")
				}
				cfg, err := c.ast.Map()
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				o, err := yaml.Marshal(cfg)
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "variables",
			Filename:    "variables.yaml",
			Description: "current variable contexts of the running Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				if c.vars == nil {
					return []byte("error: failed no variables by the coordinator")
				}
				vars := make([]map[string]interface{}, 0, len(c.vars))
				for _, v := range c.vars {
					m, err := v.Map()
					if err != nil {
						return []byte(fmt.Sprintf("error: %q", err))
					}
					vars = append(vars, m)
				}
				o, err := yaml.Marshal(struct {
					Variables []map[string]interface{} `yaml:"variables"`
				}{
					Variables: vars,
				})
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "computed-config",
			Filename:    "computed-config.yaml",
			Description: "current computed configuration of the running Elastic Agent after variable substitution",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				o, err := marshalPolicyYAML(c.derivedConfig)
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "components-expected",
			Filename:    "components-expected.yaml",
			Description: "current expected components model of the running Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				redacted := stripComponentUnitsConfig(c.componentModel)
				o, err := yaml.Marshal(struct {
					Components []component.Component `yaml:"components"`
				}{
					Components: redacted,
				})
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "components-actual",
			Filename:    "components-actual.yaml",
			Description: "actual components model of the running Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				components := c.State().Components

				componentConfigs := make([]component.Component, len(components))
				for i := 0; i < len(components); i++ {
					componentConfigs[i] = components[i].Component
				}
				redacted := stripComponentUnitsConfig(componentConfigs)
				o, err := yaml.Marshal(struct {
					Components []component.Component `yaml:"components"`
				}{
					Components: redacted,
				})
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "state",
			Filename:    "state.yaml",
			Description: "current state of running components by the Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				type StateComponentOutput struct {
					ID    string                 `yaml:"id"`
					State runtime.ComponentState `yaml:"state"`
				}
				type StateCollectorStatus struct {
					Status     componentstatus.Status           `yaml:"status"`
					Err        string                           `yaml:"error,omitempty"`
					Timestamp  string                           `yaml:"timestamp"`
					Components map[string]*StateCollectorStatus `yaml:"components,omitempty"`
				}
				type StateCPULimit struct {
					State              cpulimit.State `yaml:"state"`
					ConfiguredPercent  int            `yaml:"configured_percent"`
					TargetCPUs         float64        `yaml:"target_cpus"`
					ActiveQuota        string         `yaml:"active_quota"`
					ActiveQuotaCPUs    float64        `yaml:"active_quota_cpus,omitempty"`
					EffectiveQuota     string         `yaml:"effective_quota"`
					EffectiveQuotaCPUs float64        `yaml:"effective_quota_cpus,omitempty"`
					Err                string         `yaml:"error,omitempty"`
					Reason             string         `yaml:"reason,omitempty"`
				}
				type StateHookOutput struct {
					State          agentclient.State      `yaml:"state"`
					Message        string                 `yaml:"message"`
					FleetState     agentclient.State      `yaml:"fleet_state"`
					FleetMessage   string                 `yaml:"fleet_message"`
					LogLevel       logp.Level             `yaml:"log_level"`
					Components     []StateComponentOutput `yaml:"components"`
					Collector      *StateCollectorStatus  `yaml:"collector,omitempty"`
					UpgradeDetails *details.Details       `yaml:"upgrade_details,omitempty"`
					CPULimit       *StateCPULimit         `yaml:"cpu_limit,omitempty"`
				}

				var toCollectorStatus func(status *status.AggregateStatus) *StateCollectorStatus
				toCollectorStatus = func(status *status.AggregateStatus) *StateCollectorStatus {
					s := &StateCollectorStatus{
						Status:    status.Status(),
						Timestamp: status.Timestamp().Format(time.RFC3339Nano),
					}
					statusErr := status.Err()
					if statusErr != nil {
						s.Err = statusErr.Error()
					}
					if len(status.ComponentStatusMap) > 0 {
						s.Components = make(map[string]*StateCollectorStatus, len(status.ComponentStatusMap))
						for k, v := range status.ComponentStatusMap {
							s.Components[k] = toCollectorStatus(v)
						}
					}
					return s
				}

				s := c.State()
				n := len(s.Components)
				compStates := make([]StateComponentOutput, n)
				for i := 0; i < n; i++ {
					compStates[i] = StateComponentOutput{
						ID:    s.Components[i].Component.ID,
						State: s.Components[i].State,
					}
				}
				var collectorStatus *StateCollectorStatus
				if s.Collector != nil {
					collectorStatus = toCollectorStatus(s.Collector)
				}
				// The section is left out only when the agent has no CPU limit controller.
				var cpuLimit *StateCPULimit
				if s.CPULimit != nil {
					cpuLimit = &StateCPULimit{
						State:              s.CPULimit.State,
						ConfiguredPercent:  s.CPULimit.Configured.Percent(),
						TargetCPUs:         s.CPULimit.TargetQuota.CPUsOrZero(),
						ActiveQuota:        s.CPULimit.ActiveQuota.Kind.Name(),
						ActiveQuotaCPUs:    s.CPULimit.ActiveQuota.CPUsOrZero(),
						EffectiveQuota:     s.CPULimit.EffectiveQuota.Kind.Name(),
						EffectiveQuotaCPUs: s.CPULimit.EffectiveQuota.CPUsOrZero(),
						Reason:             s.CPULimit.Reason,
					}
					if s.CPULimit.Err != nil {
						cpuLimit.Err = s.CPULimit.Err.Error()
					}
				}
				output := StateHookOutput{
					State:          s.State,
					Message:        s.Message,
					FleetState:     s.FleetState,
					FleetMessage:   s.FleetMessage,
					LogLevel:       s.LogLevel,
					Components:     compStates,
					Collector:      collectorStatus,
					UpgradeDetails: s.UpgradeDetails,
					CPULimit:       cpuLimit,
				}
				o, err := yaml.Marshal(output)
				if err != nil {
					return []byte(fmt.Sprintf("error: %q", err))
				}
				return o
			},
		},
		{
			Name:        "otel",
			Filename:    "otel.yaml",
			Description: "current otel configuration used by the Elastic Agent",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				if c.otelCfg == nil {
					return []byte("no active OTel configuration")
				}
				o, err := yaml.Marshal(c.otelCfg.ToStringMap())
				if err != nil {
					return []byte(fmt.Sprintf("error: failed to convert to yaml: %v", err))
				}
				return o
			},
		},
		diagnostics.Hook{
			Name:        "otel-merged",
			Filename:    "otel-merged.yaml",
			Description: "Final otel configuration used by the Elastic Agent. Includes hybrid mode config and component config.",
			ContentType: "application/yaml",
			Hook: func(_ context.Context) []byte {
				mergedCfg := c.otelMgr.MergedOtelConfig()
				if mergedCfg == nil {
					return []byte("no active OTel configuration")
				}
				o, err := yaml.Marshal(mergedCfg.ToStringMap())
				if err != nil {
					return []byte(fmt.Sprintf("error: failed to convert to yaml: %v", err))
				}
				return o
			},
		},
	}
	return hooks
}

// stripComponentUnitsConfig returns a copy of the components with Unit.Config
// removed to prevent secret leakage in diagnostics.
func stripComponentUnitsConfig(comps []component.Component) []component.Component {
	result := make([]component.Component, len(comps))
	copy(result, comps)
	for i := range result {
		units := make([]component.Unit, len(result[i].Units))
		copy(units, result[i].Units)
		for j := range units {
			units[j].Config = nil
		}
		result[i].Units = units
	}
	return result
}

// runner performs the actual work of running all the managers.
// Called on the main Coordinator goroutine, from Coordinator.Run.
//
// if one of the managers terminates the others are also stopped and then the whole runner returns
func (c *Coordinator) runner(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	defer c.componentPIDTicker.Stop()

	// We run nil checks before starting the various managers so that unit tests
	// only have to initialize / mock the specific components they're testing.
	// If a manager is nil, we prebuffer its return channel with nil also so
	// handleCoordinatorDone doesn't block waiting for its result on shutdown.
	// In a live agent, the manager fields are never nil.

	runtimeErrCh := make(chan error, 1)
	if c.runtimeMgr != nil {
		go func() {
			err := c.runtimeMgr.Run(ctx)
			cancel()
			runtimeErrCh <- err
		}()
	} else {
		runtimeErrCh <- nil
	}

	configErrCh := make(chan error, 1)
	if c.configMgr != nil {
		go func() {
			err := c.configMgr.Run(ctx)
			cancel()
			configErrCh <- err
		}()
	} else {
		configErrCh <- nil
	}

	varsErrCh := make(chan error, 1)
	if c.varsMgr != nil {
		go func() {
			err := c.varsMgr.Run(ctx)
			cancel()
			varsErrCh <- err
		}()
	} else {
		varsErrCh <- nil
	}

	otelErrCh := make(chan error, 1)
	if c.otelMgr != nil {
		go func() {
			err := c.otelMgr.Run(ctx)
			cancel()
			otelErrCh <- err
		}()
	} else {
		otelErrCh <- nil
	}

	hostInfoDone := make(chan struct{})
	if c.hostInfo != nil {
		go func() {
			defer close(hostInfoDone)
			if err := c.hostInfo.Run(ctx); err != nil && ctx.Err() == nil {
				c.logger.Errorf("Failed watching host information: %v", err)
			}
		}()
	} else {
		close(hostInfoDone)
	}

	cpuLimitDone := make(chan struct{})
	if c.cpuLimit != nil {
		go func() {
			defer close(cpuLimitDone)
			c.cpuLimit.Run(ctx)
		}()
	} else {
		close(cpuLimitDone)
	}

	upgradeMarkerWatcherErrCh := make(chan error, 1)
	if c.upgradeMgr != nil && c.upgradeMgr.MarkerWatcher() != nil {
		err := c.upgradeMgr.MarkerWatcher().Run(ctx)
		if err != nil {
			upgradeMarkerWatcherErrCh <- err
		} else {
			upgradeMarkerWatcherErrCh <- nil
		}
	} else {
		upgradeMarkerWatcherErrCh <- nil
	}

	// Keep looping until the context ends.
	for ctx.Err() == nil {
		c.runLoopIteration(ctx)
	}
	<-hostInfoDone

	// If we got fatal errors from any of the managers, return them.
	// Otherwise, just return the context's closing error.
	err := collectManagerErrors(managerShutdownTimeoutForComponents(c.logger, c.componentModel), varsErrCh, runtimeErrCh, configErrCh, otelErrCh, upgradeMarkerWatcherErrCh, cpuLimitDone)
	if err != nil {
		c.logger.Debugf("Manager errors on Coordinator shutdown: %v", err.Error())
		return err
	}
	return ctx.Err()
}

// runLoopIteration runs one iteration of the Coorinator's internal run
// loop in a standalone helper function to enable testing.
func (c *Coordinator) runLoopIteration(ctx context.Context) {
	select {
	case <-ctx.Done():
		return

	case runtimeErr := <-c.managerChans.runtimeManagerError:
		// runtime manager errors report the result of a policy update.
		// Coordinator transitions from starting to healthy when a policy update
		// is successful.
		c.setRuntimeUpdateError(runtimeErr)
		if runtimeErr == nil {
			c.setCoordinatorState(agentclient.Healthy, "Running")
		}

	case configErr := <-c.managerChans.configManagerError:
		if c.isManaged {
			var wErr *WarningError
			if configErr == nil {
				c.setFleetState(agentclient.Healthy, "Connected")
			} else if errors.As(configErr, &wErr) {
				// we received a warning from Fleet, set state to degraded and the warning as state string
				c.setFleetState(agentclient.Degraded, wErr.Error())
			} else {
				c.setFleetState(agentclient.Failed, configErr.Error())
			}
		} else {
			// not managed gets sets as an overall error for the agent
			c.setConfigManagerError(configErr)
		}

	case actionsErr := <-c.managerChans.actionsError:
		c.setConfigManagerActionsError(actionsErr)

	case varsErr := <-c.managerChans.varsManagerError:
		c.setVarsManagerError(varsErr)

	case otelErr := <-c.managerChans.otelManagerError:
		c.setOTelError(otelErr)

	case overrideState := <-c.overrideStateChan:
		c.setOverrideState(overrideState)

	case upgradeDetails := <-c.upgradeDetailsChan:
		c.setUpgradeDetails(upgradeDetails)

	case c.heartbeatChan <- struct{}{}:

	case <-c.componentPIDTicker.C:
		// if we hit the ticker and we've got a new PID,
		// reload the component model
		if c.componentPidRequiresUpdate.Swap(false) {
			err := c.refreshComponentModel(ctx)
			if err != nil {
				err = fmt.Errorf("error refreshing component model for PID update: %w", err)
				c.logger.Errorf("%s", err)
			}
		}

	case componentState := <-c.managerChans.runtimeManagerUpdate:
		// New component change reported by the runtime manager via
		// Coordinator.watchRuntimeComponents(), merge it with the
		// Coordinator state.
		c.applyComponentState(componentState)

	case change := <-c.managerChans.configManagerUpdate:
		err := c.processConfigChange(ctx, change)
		if err != nil {
			c.logger.Errorf("%s", err)
		}
		if c.isManaged {
			c.setConfigManagerActionsError(err)
		}

	case vars := <-c.managerChans.varsManagerUpdate:
		if ctx.Err() == nil {
			c.processVars(ctx, vars)
		}

	case collectorStatus := <-c.managerChans.otelManagerCollectorUpdate:
		c.state.Collector = collectorStatus
		c.stateNeedsRefresh = true

	case cpuLimitState := <-c.managerChans.cpuLimitUpdate:
		c.setCPULimitState(cpuLimitState)

	case <-c.startGate.readyC():
		// The controller is initialized, so the held components start.
		if c.startGate.release() {
			c.startHeldComponents(ctx)
		}

	case <-c.startGate.timerC():
		// Components waited for the CPU limit for too long.
		c.handleStartTimeout(ctx)

	case ll := <-c.logLevelCh:
		if ctx.Err() == nil {
			c.processLogLevel(ctx, ll)
		}

	case upgradeMarker := <-c.managerChans.upgradeMarkerUpdate:
		if ctx.Err() == nil {
			c.setUpgradeDetails(upgradeMarker.Details)
		}
	}

	// If runtime transitions have been pending longer than the timeout,
	// force-apply the deferred updates to avoid getting stuck.
	if c.pendingTransitions.expired() {
		c.logger.Warn("Runtime transition timeout exceeded, force-applying deferred manager updates")
		c.forceApplyPendingTransitions()
	}

	// At the end of each iteration, if we made any changes to the state,
	// collect them and send them to stateBroadcaster.
	if c.stateNeedsRefresh {
		c.refreshState()
	}
}

// Always called on the main Coordinator goroutine.
func (c *Coordinator) processConfigChange(ctx context.Context, change ConfigChange) (err error) {
	c.migrationProgressWg.Wait()

	// processConfig will apply persisted config and set c.otelCfg before calling refreshComponentModel
	err = c.processConfig(ctx, change.Config())
	if err != nil {
		change.Fail(err)
		return fmt.Errorf("failed to apply new policy change: %w", err)
	}

	if err := change.Ack(); err != nil {
		return fmt.Errorf("failed to ack new policy change: %w", err)
	}

	return nil
}

// Always called on the main Coordinator goroutine.
func (c *Coordinator) processConfig(ctx context.Context, cfg *config.Config) (err error) {
	span, ctx := apm.StartSpan(ctx, "config", "app.internal")
	defer func() {
		apm.CaptureError(ctx, err).Send()
		span.End()
	}()

	if err = info.InjectAgentConfig(cfg); err != nil {
		return err
	}

	if err = c.secretMarkerFunc(c.logger, cfg); err != nil {
		c.logger.Errorf("failed to add secret markers: %v", err)
	}

	// override retrieved config from Fleet with persisted config from AgentConfig file

	if c.caps != nil {
		if err := applyPersistedConfig(c.logger, cfg, paths.ConfigFile(), c.isContainerizedEnvironment, c.caps.AllowFleetOverride); err != nil {
			return fmt.Errorf("could not apply persisted configuration: %w", err)
		}
	}

	// Set c.otelCfg after persisted config has been applied but before refreshComponentModel
	// so that the OTel manager receives the correct configuration
	if c.otelMgr != nil {
		c.otelCfg = cfg.OTel
	}

	// perform and verify ast translation; nothing reads the inputs from cfg after this
	m, err := cfg.ToMapStrReleasing("inputs")
	if err != nil {
		return fmt.Errorf("could not create the map from the configuration: %w", err)
	}

	// Collapse the per-container kubernetes container-log input, which the
	// Kubernetes integration marks with single_input, into a single filestream
	// watching a glob path. This has to happen before AST rendering, because it is
	// the ${kubernetes.*} references in the raw config that make the kubernetes
	// provider render the input once per discovered container.
	k8sutil.RewriteContainerLogInputs(m, c.logger)

	err = c.generateAST(cfg, m)
	c.setConfigError(err)
	if err != nil {
		return err
	}

	// The CPU limit follows the AST in use.
	agentLimits, err := limits.Parse(cfg)
	if err != nil {
		return fmt.Errorf("invalid limits configuration: %w", err)
	}
	if c.cpuLimit != nil {
		c.cpuLimit.Set(agentLimits.CPU)
	}

	// pass the observed vars from the AST to the varsMgr
	err = c.observeASTVars(ctx)
	if err != nil {
		// only possible error here is the context being cancelled
		return err
	}

	protectionConfig, err := protection.GetAgentProtectionConfig(m)
	if err != nil && !errors.Is(err, protection.ErrNotFound) {
		return fmt.Errorf("could not read the agent protection configuration: %w", err)
	}
	c.setProtection(protectionConfig)

	currentCfg, err := configuration.NewFromConfig(cfg)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	// Only Settings is read later; holding UCfg would retain a full copy of the policy tree.
	currentCfg.UCfg = nil
	c.currentCfg = currentCfg

	// Standalone mode has no dedicated notification channel unlike managed mode,
	// so the log level is read from the policy config on each reload.
	if c.agentInfo.IsStandalone() {
		ll := currentCfg.Settings.LoggingConfig.Level
		if ll != c.state.LogLevel {
			// set log level for the coordinator
			c.setLogLevel(ll)
			// set global log level
			logger.SetLevel(ll)
			c.logger.Infof("log level changed to %s", ll.String())
		}
	}

	// Both modes read tags from the policy config so no dedicated notification channel is needed.
	tags := info.NormalizeTags(currentCfg.Settings.Tags)
	if !slices.Equal(tags, c.state.Tags) {
		c.setTags(tags)
		c.logger.Infof("tags changed to %v", tags)
	}

	return c.refreshComponentModel(ctx)
}

// Generate the AST for a new incoming configuration and, if successful,
// assign it to the Coordinator's ast field.
func (c *Coordinator) generateAST(cfg *config.Config, m map[string]interface{}) (err error) {
	defer func() {
		// Update configErr, which stores the results of the most recent policy
		// update and is merged into the Coordinator state in
		// generateReportableState.
		c.setConfigError(err)
	}()

	rawAst, err := transpiler.NewAST(m)
	if err != nil {
		return fmt.Errorf("could not create the AST from the configuration: %w", err)
	}

	// applying updated agent process limits
	if err := limits.Apply(cfg); err != nil {
		return fmt.Errorf("could not update limits config: %w", err)
	}

	if err := features.Apply(cfg); err != nil {
		return fmt.Errorf("could not update feature flags config: %w", err)
	}

	// Check the upgrade and monitoring managers before updating them. Real
	// Coordinators always have them, but not all tests do, and in that case
	// we should skip the Reload call rather than segfault.

	if c.upgradeMgr != nil {
		if err := c.upgradeMgr.Reload(cfg); err != nil {
			return fmt.Errorf("failed to reload upgrade manager configuration: %w", err)
		}
	}

	if c.monitorMgr != nil {
		if err := c.monitorMgr.Reload(cfg); err != nil {
			return fmt.Errorf("failed to reload monitor manager configuration: %w", err)
		}
	}

	if c.monitoringServerReloader != nil {
		if err := c.monitoringServerReloader.Reload(cfg); err != nil {
			return fmt.Errorf("failed to reload monitor manager configuration: %w", err)
		}
	}

	c.ast = rawAst
	c.renderCache.Reset()
	return nil
}

func applyPersistedConfig(logger *logger.Logger, cfg *config.Config, configFile string, checkFns ...func() bool) error {
	for checkNo, checkFn := range checkFns {
		if !checkFn() {
			// Feature is disabled, nothing to do
			logger.Infof("Applying persisted configuration is disabled by check with idx %d.", checkNo)
			return nil
		}
	}

	f, err := os.OpenFile(configFile, os.O_RDONLY, 0)
	if err != nil && os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return fmt.Errorf("opening config file: %w", err)
	}
	defer f.Close()

	persisted, err := config.NewConfigFrom(f)
	if err != nil {
		return fmt.Errorf("parsing persisted config: %w", err)
	}

	err = cfg.Merge(persisted)
	if err != nil {
		return fmt.Errorf("merging persisted config: %w", err)
	}
	return nil
}

// observeASTVars identifies the variables that are referenced in the computed AST and passed to
// the varsMgr so it knows what providers are being referenced. If a providers is not being
// referenced then the provider does not need to be running.
func (c *Coordinator) observeASTVars(ctx context.Context) error {
	if c.varsMgr == nil {
		// No varsMgr (only happens in testing)
		return nil
	}
	var vars []string
	if c.ast != nil {
		inputs, ok := transpiler.Lookup(c.ast, "inputs")
		if ok {
			vars = inputs.Vars(vars, c.varsMgr.DefaultProvider())
		}
		outputs, ok := transpiler.Lookup(c.ast, "outputs")
		if ok {
			vars = outputs.Vars(vars, c.varsMgr.DefaultProvider())
		}
	}
	updated, err := c.varsMgr.Observe(ctx, vars)
	if err != nil {
		// context cancel
		return err
	}
	if updated != nil {
		// provided an updated set of vars (observed changed)
		c.vars = updated
	}
	return nil
}

// getDynamicInputs returns the set of dynamic inputs based on the information recorded while
// rendering the inputs.
//
// An input is dynamic when it was rendered from a dynamic variable provider and it resolved at
// least one variable owned by that provider which isn't listed in staticVariables. If no provider
// variables were recorded for an input we can't tell whether it is static, so it stays flagged
// as dynamic.
// Returns a map of input ID to bool.
func getDynamicInputs(
	log *logger.Logger,
	renderedInputs map[string]transpiler.RenderedInputInfo,
	staticVariables []string,
) map[string]bool {
	dynamicInputs := make(map[string]bool)
	for inputId, info := range renderedInputs {
		if !composable.IsDynamic(info.DynamicProvider) {
			continue
		}
		// keep inputs without recorded variables flagged as dynamic
		isDynamic := len(info.ProviderVars) == 0
		for _, name := range info.ProviderVars {
			if !isStaticVariable(staticVariables, name) {
				isDynamic = true
				break
			}
		}
		if !isDynamic {
			log.Debugf(
				"Input %s is not treated as dynamic, all %s provider variables it uses (%v) are configured as static",
				inputId, info.DynamicProvider, info.ProviderVars,
			)
			continue
		}
		dynamicInputs[inputId] = true
	}
	return dynamicInputs
}

// isStaticVariable reports whether the variable name is covered by one of the configured static
// variables, either by an exact match or as a '.'-separated path prefix. For example
// `kubernetes.node` covers `kubernetes.node.name` but not `kubernetes.nodename`.
func isStaticVariable(staticVariables []string, name string) bool {
	for _, static := range staticVariables {
		if name == static || strings.HasPrefix(name, static+".") {
			return true
		}
	}
	return false
}

// renderedInputsForLog turns the variable introspection results into a value suitable for
// structured logging.
func renderedInputsForLog(renderedInputs map[string]transpiler.RenderedInputInfo) map[string]any {
	loggable := make(map[string]any, len(renderedInputs))
	for inputId, info := range renderedInputs {
		loggable[inputId] = map[string]any{
			"dynamic_provider": info.DynamicProvider,
			"provider_vars":    info.ProviderVars,
		}
	}
	return loggable
}

// processVars updates the transpiler vars in the Coordinator.
// Called on the main Coordinator goroutine.
func (c *Coordinator) processVars(ctx context.Context, vars []*transpiler.Vars) {
	c.vars = vars
	err := c.refreshComponentModel(ctx)
	if err != nil {
		c.logger.Errorf("updating Coordinator variables: %s", err.Error())
	}
}

// Called on the main Coordinator goroutine.
func (c *Coordinator) processLogLevel(ctx context.Context, ll logp.Level) {
	// do not refresh component model if log level did not change
	if c.state.LogLevel != ll {
		c.setLogLevel(ll)
		err := c.refreshComponentModel(ctx)
		if err != nil {
			c.logger.Errorf("updating log level: %s", err.Error())
		}
	}
}

// Regenerate the component model based on the current vars and AST, then
// forward the result to the runtime manager.
// Always called on the main Coordinator goroutine.
func (c *Coordinator) refreshComponentModel(ctx context.Context) (err error) {
	if c.ast == nil || c.vars == nil {
		// Nothing to process yet
		return nil
	}

	defer func() {
		// Update componentModelErr with the results.
		c.setComponentModelError(err)
	}()

	span, ctx := apm.StartSpan(ctx, "refreshComponentModel", "app.internal")
	defer func() {
		apm.CaptureError(ctx, err).Send()
		span.End()
	}()

	// regenerate the component model
	err = c.generateComponentModel()
	if err != nil {
		return fmt.Errorf("generating component model: %w", err)
	}

	// ensure all components have working directories
	err = c.ensureComponentWorkDirs()
	if err != nil {
		return fmt.Errorf("ensuring component work dirs exists: %w", err)
	}

	signed, err := component.SignedFromPolicy(c.derivedConfig)
	if err != nil {
		if !errors.Is(err, component.ErrNotFound) {
			c.logger.Errorf("Failed to parse \"signed\" properties: %v", err)
			return err
		}

		// Some "signed" properties are not found, continue.
		c.logger.Debugf("Continue with missing \"signed\" properties: %v", err)
	}

	model := &component.Model{
		Components: c.componentModel,
		Signed:     signed,
	}
	c.state.PolicyConfiguredActionTypes = policyConfiguredActionTypes(c.componentModel)
	c.state.PolicyApplied = true
	if c.startGate.hold() {
		// Only exempt components start while the start gate holds.
		var exempt []component.Component
		for _, comp := range c.componentModel {
			if cpuLimitExempt(comp) {
				exempt = append(exempt, comp)
			}
		}
		model.Components = exempt
	}

	c.logger.Info("Updating running component model")
	if c.logger.IsDebug() {
		// With encodes the components eagerly, so only pay for it when it can be logged
		c.logger.With("components", model.Components).Debug("Updating running component model")
	}
	c.updateManagersWithConfig(model)
	return nil
}

// cpuLimitExempt reports whether comp may start before the CPU cap is in place. Fleet Server and service components
// are exempt.
func cpuLimitExempt(comp component.Component) bool {
	if comp.InputType == fleetServer {
		return true
	}
	// Service specs with a command are not exempt.
	return comp.InputSpec != nil && comp.InputSpec.Spec.Command == nil && comp.InputSpec.Spec.Service != nil
}

// handleStartTimeout marks the start as timed out.
func (c *Coordinator) handleStartTimeout(ctx context.Context) {
	c.stateNeedsRefresh = true
	if c.startGate.handleTimeout() {
		c.startHeldComponents(ctx)
	}
}

// startHeldComponents starts the components held by the start gate.
func (c *Coordinator) startHeldComponents(ctx context.Context) {
	if err := c.refreshComponentModel(ctx); err != nil {
		c.logger.Errorf("error refreshing component model after the CPU limit was ready: %v", err)
	}
}

// updateManagersWithConfig updates runtime managers with the component model.
//
// When components move between the process and OTel runtimes, the old
// runtime must fully stop the component before the new runtime starts it.
// Otherwise both instances run simultaneously and compete for shared
// resources (filestream registry, log cursors, ports), causing duplicate
// log ingestion.
//
// To handle this without blocking, the receiving manager gets a model
// that excludes the transitioning components. A pendingManagerUpdate is
// stored for each direction. When applyComponentState sees the old
// instances reach STOPPED, it applies the full model to the receiving
// manager. If a new config arrives while transitions are in progress,
// it is queued and applied once all current transitions complete.
func (c *Coordinator) updateManagersWithConfig(model *component.Model) {
	// If there are pending transitions from a previous update, queue this
	// model to be applied once they complete. Applying it now could start
	// new instances while old ones are still shutting down.
	if c.pendingTransitions.active() {
		c.logger.Info("Runtime transitions still in progress, queuing new component model")
		c.queuedModel = model
		return
	}

	runtimeModel, otelModel := c.splitModelBetweenManagers(model)
	tr := c.detectRuntimeTransitions(runtimeModel, otelModel)

	// Send current models to both managers -- this stops old instances
	// without starting new ones for transitioning components.
	c.logger.With("component_ids", componentIDs(tr.currentRuntimeModel.Components)).Debug("Updating runtime manager model")
	c.runtimeMgr.Update(tr.currentRuntimeModel)
	c.applyOTelUpdate(tr.currentOTelComponents)

	// Defer full model updates for each transition direction.
	if len(tr.movingToOtel) > 0 {
		ids := maps.Keys(tr.movingToOtel)
		c.logger.With("component_ids", ids).Info("Deferring OTel components until process instances stop")
		fullOTelComponents := tr.fullOTelComponents
		c.pendingTransitions.toOTel = &pendingManagerUpdate{
			waiting: tr.movingToOtel,
			apply: func() {
				c.logger.Infof("All process-to-OTel transitioning components have stopped in the process runtime, applying OTel update to start them as OTel receivers: %v", ids)
				c.applyOTelUpdate(fullOTelComponents)
			},
		}
	}

	if len(tr.movingToProcess) > 0 {
		ids := maps.Keys(tr.movingToProcess)
		c.logger.With("component_ids", ids).Info("Deferring runtime components until OTel instances stop")
		fullRuntimeModel := tr.fullRuntimeModel
		c.pendingTransitions.toProcess = &pendingManagerUpdate{
			waiting: tr.movingToProcess,
			apply: func() {
				c.logger.Infof("All OTel-to-process transitioning components have stopped in the OTel runtime, applying runtime update to start them as processes: %v", ids)
				c.runtimeMgr.Update(fullRuntimeModel)
			},
		}
	}

	if c.pendingTransitions.active() {
		c.pendingTransitions.deadline = time.Now().Add(transitionTimeout)
	}
}

// detectRuntimeTransitions compares the desired models against the current
// coordinator state to find components that are moving between runtimes.
// It returns filtered "current" models (excluding transitioning components)
// and the full models to apply once the transitions complete.
func (c *Coordinator) detectRuntimeTransitions(
	runtimeModel *component.Model,
	otelModel *component.Model,
) runtimeTransitionResult {
	currentRuntime := make(map[string]component.RuntimeManager, len(c.state.Components))
	for _, compState := range c.state.Components {
		currentRuntime[compState.Component.ID] = compState.Component.RuntimeManager
	}

	result := runtimeTransitionResult{
		movingToOtel:       make(map[string]bool),
		movingToProcess:    make(map[string]bool),
		fullRuntimeModel:   *runtimeModel,
		fullOTelComponents: otelModel.Components,
	}

	currentOTelComponents := make([]component.Component, 0, len(otelModel.Components))
	for _, comp := range otelModel.Components {
		if currentRuntime[comp.ID] == component.ProcessRuntimeManager {
			result.movingToOtel[comp.ID] = true
		} else {
			currentOTelComponents = append(currentOTelComponents, comp)
		}
	}
	result.currentOTelComponents = currentOTelComponents

	currentRuntimeModel := *runtimeModel
	currentRuntimeComponents := make([]component.Component, 0, len(runtimeModel.Components))
	for _, comp := range runtimeModel.Components {
		if currentRuntime[comp.ID] == component.OtelRuntimeManager {
			result.movingToProcess[comp.ID] = true
		} else {
			currentRuntimeComponents = append(currentRuntimeComponents, comp)
		}
	}
	currentRuntimeModel.Components = currentRuntimeComponents
	result.currentRuntimeModel = currentRuntimeModel

	return result
}

// componentIDs extracts the IDs from a slice of components for logging.
func componentIDs(components []component.Component) []string {
	ids := make([]string, len(components))
	for i, comp := range components {
		ids[i] = comp.ID
	}
	return ids
}

// applyOTelUpdate sends an update to the OTel manager.
func (c *Coordinator) applyOTelUpdate(components []component.Component) {
	ids := componentIDs(components)
	c.logger.With("component_ids", ids).Debug("Updating otel manager model")
	if len(ids) > 0 {
		c.logger.With("component_ids", ids).Info("Using OpenTelemetry collector runtime.")
	}
	otelCfg := c.otelCfg
	if c.startGate.isHeld() {
		// The otel pipelines wait for the CPU cap like the held components.
		otelCfg = nil
	}
	c.otelMgr.Update(otelCfg, c.currentCfg.Settings.MonitoringConfig, c.state.LogLevel, components)
}

// forceApplyPendingTransitions applies all deferred updates regardless of
// whether the waited components have stopped. This is called when the
// transition timeout expires to prevent the coordinator from getting stuck.
func (c *Coordinator) forceApplyPendingTransitions() {
	if c.pendingTransitions.toOTel != nil {
		c.logger.Warnf("Force-applying OTel update, still waiting on: %v", maps.Keys(c.pendingTransitions.toOTel.waiting))
		c.pendingTransitions.toOTel.apply()
	}
	if c.pendingTransitions.toProcess != nil {
		c.logger.Warnf("Force-applying runtime update, still waiting on: %v", maps.Keys(c.pendingTransitions.toProcess.waiting))
		c.pendingTransitions.toProcess.apply()
	}
	c.pendingTransitions = pendingRuntimeTransitions{}

	if c.queuedModel != nil {
		c.logger.Info("Applying queued component model after forced transition")
		model := c.queuedModel
		c.queuedModel = nil
		c.updateManagersWithConfig(model)
	}
}

// checkPendingManagerUpdate is called from applyComponentState when a component
// reaches STOPPED. It checks both pending transition directions and removes
// the component from their wait sets. When a wait set becomes empty, the
// deferred update is applied.
func (c *Coordinator) checkPendingManagerUpdate(componentID string) {
	c.pendingTransitions.toOTel = c.checkAndApplyPending(c.pendingTransitions.toOTel, componentID)
	c.pendingTransitions.toProcess = c.checkAndApplyPending(c.pendingTransitions.toProcess, componentID)

	// If all transitions are done and a model was queued, apply it now.
	if !c.pendingTransitions.active() && c.queuedModel != nil {
		c.logger.Info("All runtime transitions complete, applying queued component model")
		model := c.queuedModel
		c.queuedModel = nil
		c.pendingTransitions = pendingRuntimeTransitions{}
		c.updateManagersWithConfig(model)
	}
}

// checkAndApplyPending removes componentID from a pending update's wait set.
// If the wait set becomes empty, the deferred update is applied and nil is
// returned. Otherwise the pending update is returned unchanged.
func (c *Coordinator) checkAndApplyPending(p *pendingManagerUpdate, componentID string) *pendingManagerUpdate {
	if p == nil {
		return nil
	}
	if !p.waiting[componentID] {
		return p
	}
	delete(p.waiting, componentID)
	c.logger.Infof("Component %q stopped, %d remaining before deferred update", componentID, len(p.waiting))
	if len(p.waiting) == 0 {
		p.apply()
		return nil
	}
	return p
}

// splitModelBetweenManager splits the model components between the runtime manager and the otel manager.
func (c *Coordinator) splitModelBetweenManagers(model *component.Model) (runtimeModel *component.Model, otelModel *component.Model) {
	var otelComponents, runtimeComponents []component.Component
	for _, comp := range model.Components {
		switch comp.RuntimeManager {
		case component.OtelRuntimeManager:
			otelComponents = append(otelComponents, comp)
		case component.ProcessRuntimeManager:
			runtimeComponents = append(runtimeComponents, comp)
		default:
			// this should be impossible if we parse the configuration correctly
			c.logger.Errorf("unknown runtime manager for component: %s, ignoring", comp.RuntimeManager)
		}
	}
	otelModel = &component.Model{
		Components: otelComponents,
		// the signed portion of the policy is only used by Defend, so otel doesn't need it for anything
	}
	runtimeModel = &component.Model{
		Components: runtimeComponents,
		Signed:     model.Signed,
	}
	return
}

// maybeOverrideRuntimeForComponent sets the correct runtime for the given component.
// Normally, we use the runtime set in the component itself via the configuration, but
// we may also fall back to the process runtime if the otel runtime is unsupported for
// some reason. One example is the output using unsupported config options.
func maybeOverrideRuntimeForComponent(logger *logger.Logger, runtimeCfg *component.RuntimeConfig, comp *component.Component) {
	if comp.RuntimeManager == component.ProcessRuntimeManager {
		// do nothing, the process runtime can handle any component
		return
	}
	if comp.RuntimeManager == component.OtelRuntimeManager {
		// check if the component is actually supported
		err := translate.VerifyComponentIsOtelSupported(comp)
		if err != nil {
			logger.Infof("otel runtime is not supported for component %s, switching to process runtime, reason: %v", comp.ID, err)
			comp.RuntimeManager = component.ProcessRuntimeManager
		}

		// check if the component is dynamic and use the right runtime
		// dynamic components can cause problems for the otel collector because of its expensive configuration reloading
		dynamicRuntimeManager := runtimeCfg.DynamicInputs.RuntimeManagerForDynamicInput(comp.BeatName(), comp.InputType)
		if dynamicRuntimeManager != "" && comp.Dynamic && comp.RuntimeManager != dynamicRuntimeManager {
			logger.Warnf("Component %s uses dynamic variable providers, switching to %s runtime", comp.ID, dynamicRuntimeManager)
			comp.RuntimeManager = dynamicRuntimeManager
		}
	}
}

func (c *Coordinator) isFleetServer() bool {
	for _, s := range c.state.Components {
		if s.Component.InputType == fleetServer {
			return true
		}
	}
	return false
}

func (c *Coordinator) HasEndpoint() bool {
	for _, component := range c.state.Components {
		if component.Component.InputType == endpoint {
			return true
		}
	}

	return false
}

func (c *Coordinator) ackMigration(ctx context.Context, action *fleetapi.ActionMigrate, acker acker.Acker) error {
	if err := acker.Ack(ctx, action); err != nil {
		return fmt.Errorf("failed to ack migrate action: %w", err)
	}

	if err := acker.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit migrate action: %w", err)
	}

	return nil
}

// generateComponentModel regenerates the configuration tree and
// components from the current AST and vars and returns the result.
// Called only on the main Coordinator goroutine.
func (c *Coordinator) generateComponentModel() (err error) {
	ast := c.ast.ShallowClone()

	// perform variable substitution for inputs
	inputs, ok := transpiler.Lookup(ast, "inputs")
	var renderedInputInfo map[string]transpiler.RenderedInputInfo
	var renderedInputs *transpiler.RenderedInputs
	if ok {
		renderedInputs, err = transpiler.RenderInputsCached(inputs, c.vars, c.renderCache)
		if err != nil {
			return fmt.Errorf("rendering inputs failed: %w", err)
		}
		renderedInputInfo = renderedInputs.Info
		// the rendered inputs are added to the map form of the policy below, straight from
		// the render cache, instead of being converted from the tree on every refresh
		err = transpiler.Insert(ast, transpiler.NewList(nil), "inputs")
		if err != nil {
			return fmt.Errorf("inserting rendered inputs failed: %w", err)
		}
	}

	// perform variable substitution for outputs
	// outputs only support the context variables (dynamic provides are not provide to the outputs)
	outputs, ok := transpiler.Lookup(ast, "outputs")
	if ok {
		renderedOutputs, err := transpiler.RenderOutputs(outputs, c.vars)
		if err != nil {
			return fmt.Errorf("rendering outputs failed: %w", err)
		}
		err = transpiler.Insert(ast, renderedOutputs, "outputs")
		if err != nil {
			return fmt.Errorf("inserting rendered outputs failed: %w", err)
		}
	}

	cfg, err := ast.Map()
	if err != nil {
		return fmt.Errorf("failed to convert ast to map[string]interface{}: %w", err)
	}
	if renderedInputs != nil {
		cfg["inputs"] = renderedInputs.Maps()
	}
	var configInjector component.GenerateMonitoringCfgFn
	if c.monitorMgr != nil && c.monitorMgr.Enabled() {
		configInjector = c.monitorMgr.MonitoringConfig
	}

	existingCompState := make(map[string]uint64, len(c.state.Components))
	for _, comp := range c.state.Components {
		existingCompState[comp.Component.ID] = comp.State.Pid
	}

	otelRuntimeModifier := func(comps []component.Component, cfg map[string]interface{}) ([]component.Component, error) {
		for i := range comps {
			maybeOverrideRuntimeForComponent(c.logger, c.currentCfg.Settings.Internal.Runtime, &comps[i])
		}
		return comps, nil
	}
	dynamicInputs := getDynamicInputs(
		c.logger, renderedInputInfo, c.currentCfg.Settings.Internal.Runtime.DynamicInputs.StaticVariables)
	if c.logger.IsDebug() {
		// building the introspection details isn't free, only do it when it can be logged
		c.logger.With(
			"dynamic_inputs", dynamicInputs,
			"rendered_dynamic_inputs", renderedInputsForLog(renderedInputInfo),
		).Debugf("Dynamic inputs found")
	}
	comps, err := c.specs.ToComponents(
		cfg,
		c.currentCfg.Settings.Internal.Runtime,
		append(c.modifiers, otelRuntimeModifier),
		configInjector,
		c.state.LogLevel,
		c.agentInfo,
		existingCompState,
		dynamicInputs,
		component.WithExpectedConfigCache(c.expectedConfigCache),
		component.WithAgentInfo(c.componentAgentInfo()),
	)
	if err != nil {
		return fmt.Errorf("failed to render components: %w", err)
	}

	// Filter any disallowed inputs/outputs from the components
	comps = c.filterByCapabilities(comps)

	// If we made it this far, update our internal derived values and
	// return with no error
	c.derivedConfig = cfg

	lastComponentModel := c.componentModel
	c.componentModel = comps

	c.checkAndLogUpdate(lastComponentModel)

	return nil
}

// componentAgentInfo returns the agent info for every component.
func (c *Coordinator) componentAgentInfo() *proto.AgentInfo {
	var tags []string
	if features.IncludeTagsInEvents() {
		tags = c.agentInfo.GetTags()
	}
	return &proto.AgentInfo{
		Id:           c.agentInfo.AgentID(),
		Version:      c.agentInfo.Version(),
		Snapshot:     c.agentInfo.Snapshot(),
		Mode:         runtime.ProtoAgentMode(c.agentInfo),
		Unprivileged: c.agentInfo.Unprivileged(),
		Tags:         tags,
	}
}

// compares the last component model with an updated model,
// logging any differences.
func (c *Coordinator) checkAndLogUpdate(lastComponentModel []component.Component) {
	if lastComponentModel == nil {
		c.logger.Debugf("Received initial component update; total of %d components", len(c.componentModel))
		return
	}

	type compCheck struct {
		inCurrent bool
		inLast    bool

		diffUnits map[string]diffCheck
	}

	lastCompMap := convertComponentListToMap(lastComponentModel)
	currentCompMap := convertComponentListToMap(c.componentModel)

	compDiffMap := map[string]compCheck{}
	outDiffMap := map[string]diffCheck{}
	// kinda-callbacks for dealing with output logic
	foundInLast := func(outName string) {
		if outDiff, ok := outDiffMap[outName]; ok {
			outDiff.inLast = true
			outDiffMap[outName] = outDiff
		} else {
			outDiffMap[outName] = diffCheck{inLast: true}
		}
	}

	foundInUpdated := func(outName string) {
		if outDiff, ok := outDiffMap[outName]; ok {
			outDiff.inNew = true
			outDiffMap[outName] = outDiff
		} else {
			outDiffMap[outName] = diffCheck{inNew: true}
		}
	}

	// diff the maps

	// find added & updated components
	for id, comp := range currentCompMap {
		// check output
		foundInUpdated(comp.OutputType)
		// compare with last state
		diff := compCheck{inCurrent: true}
		if lastComp, ok := lastCompMap[id]; ok {
			diff.inLast = true
			// if the unit is in both the past and previous, check for updated units
			diff.diffUnits = diffUnitList(lastComp.Units, comp.Units)
			foundInLast(lastComp.OutputType)
			// a bit of optimization: after we're done, we'll need to iterate over lastCompMap to fetch removed units,
			// so delete items we don't need to iterate over
			delete(lastCompMap, id)
		}
		compDiffMap[id] = diff
	}

	// find removed components
	// if something is still in this map, that means it's only in this map
	for id, comp := range lastCompMap {
		compDiffMap[id] = compCheck{inLast: true}
		foundInLast(comp.OutputType)
	}

	addedList := []string{}
	removedList := []string{}

	formattedUpdated := []string{}

	// reduced to list of added/removed outputs
	addedOutputs := []string{}
	removedOutputs := []string{}

	// take our diff map and format everything for output
	for id, diff := range compDiffMap {
		if diff.inLast && !diff.inCurrent {
			removedList = append(removedList, id)
		}
		if !diff.inLast && diff.inCurrent {
			addedList = append(addedList, id)
		}
		// format a user-readable list of diffs
		if diff.inLast && diff.inCurrent {
			units := []string{}
			for unitId, state := range diff.diffUnits {
				action := ""
				if state.inLast && !state.inNew {
					action = "removed"
				}
				if state.inNew && !state.inLast {
					action = "added"
				}
				if state.updated {
					action = "updated"
				}
				if action != "" {
					units = append(units, fmt.Sprintf("(%s: %s)", unitId, action))
				}
			}
			if len(units) > 0 {
				formatted := fmt.Sprintf("%s: %v", id, units)
				formattedUpdated = append(formattedUpdated, formatted)
			}
		}
	}

	// format outputs
	for output, comp := range outDiffMap {
		if comp.inLast && !comp.inNew {
			removedOutputs = append(removedOutputs, output)
		}
		if !comp.inLast && comp.inNew {
			addedOutputs = append(addedOutputs, output)
		}
	}

	logStruct := UpdateStats{
		Components: UpdateComponentChange{
			Added:   addedList,
			Removed: removedList,
			Count:   len(c.componentModel),
			Updated: formattedUpdated,
		},
		Outputs: UpdateComponentChange{
			Added:   addedOutputs,
			Removed: removedOutputs,
		},
	}

	c.logger.Infow("component model updated", "changes", logStruct)
}

// Filter any inputs and outputs in the generated component model
// based on whether they're excluded by the capabilities config
func (c *Coordinator) filterByCapabilities(comps []component.Component) []component.Component {
	if c.caps == nil {
		// No active filters, return unchanged
		return comps
	}
	result := []component.Component{}
	for _, component := range comps {
		if component.InputSpec != nil && !c.caps.AllowInput(component.InputType) {
			c.logger.Infof("Component '%v' with input type '%v' filtered by capabilities.yml", component.ID, component.InputType)
			continue
		}
		if !c.caps.AllowOutput(component.OutputType) {
			c.logger.Infof("Component '%v' with output type '%v' filtered by capabilities.yml", component.ID, component.OutputType)
			continue
		}
		result = append(result, component)
	}
	return result
}

// helpers for checkAndLogUpdate

func convertUnitListToMap(unitList []component.Unit) map[string]component.Unit {
	unitMap := map[string]component.Unit{}
	for _, c := range unitList {
		unitMap[c.ID] = c
	}
	return unitMap
}

// policyConfiguredActionTypes returns a map from action type to the IDs of components
// in comps that handle it. Derived from the component spec rather than runtime state,
// so it includes components that have not yet started.
func policyConfiguredActionTypes(comps []component.Component) map[string][]string {
	result := make(map[string][]string)
	for _, comp := range comps {
		if comp.InputSpec == nil {
			continue
		}
		for _, typ := range comp.InputSpec.Spec.ProxiedActions {
			result[typ] = append(result[typ], comp.ID)
		}
	}
	return result
}

func convertComponentListToMap(compList []component.Component) map[string]component.Component {
	compMap := map[string]component.Component{}
	for _, c := range compList {
		compMap[c.ID] = c
	}
	return compMap
}

func diffUnitList(old, new []component.Unit) map[string]diffCheck {
	oldMap := convertUnitListToMap(old)
	newMap := convertUnitListToMap(new)

	diffMap := map[string]diffCheck{}
	// find new and updated units
	for id, newUnits := range newMap {
		diff := diffCheck{inNew: true}
		if oldUnit, ok := oldMap[id]; ok {
			diff.inLast = true
			if newUnits.Config != nil && oldUnit.Config != nil && newUnits.Config.GetSource() != nil && oldUnit.Config.GetSource() != nil {
				diff.updated = !gproto.Equal(newUnits.Config.GetSource(), oldUnit.Config.GetSource())
			}
			delete(oldMap, id)
		}
		diffMap[id] = diff
	}
	// find removed units
	for id := range oldMap {
		diffMap[id] = diffCheck{inLast: true}
	}
	return diffMap
}

// collectManagerErrors listens on the shutdown channels for the
// runtime, config, and vars managers as well as the upgrade marker
// watcher and the CPU limit controller and waits for up to the specified
// timeout for them to report their final status.
// cpuLimitDone is the controller shutdown signal.
// It returns any resulting errors as a multierror, or nil if no errors
// were reported.
// Called on the main Coordinator goroutine.
func collectManagerErrors(timeout time.Duration, varsErrCh, runtimeErrCh, configErrCh, otelErrCh, upgradeMarkerWatcherErrCh chan error, cpuLimitDone <-chan struct{}) error {
	var runtimeErr, configErr, varsErr, otelErr, upgradeMarkerWatcherErr error
	var returnedRuntime, returnedConfig, returnedVars, returnedOtel, returnedUpgradeMarkerWatcher, returnedCPULimit bool

	// in case other components are locked up, let us time out
	timeoutWait := time.NewTimer(timeout)
	defer timeoutWait.Stop()

	/*
		Wait for all managers to gently shut down. All managers send
		an error status on their termination channel after their Run method
		returns.
		Logic:
		If all manager channels return a value, or close, we're done.
		If any errors are non-nil (and not just context.Canceled), collect and
		return them with multierror.
		Otherwise, return nil.
	*/

	// combinedErr will store any reported errors as well as timeout errors
	// for unresponsive managers.
	var errs []error

waitLoop:
	for !returnedRuntime || !returnedConfig || !returnedVars || !returnedOtel || !returnedUpgradeMarkerWatcher || !returnedCPULimit {
		select {
		case runtimeErr = <-runtimeErrCh:
			returnedRuntime = true
		case configErr = <-configErrCh:
			returnedConfig = true
		case varsErr = <-varsErrCh:
			returnedVars = true
		case otelErr = <-otelErrCh:
			returnedOtel = true
		case upgradeMarkerWatcherErr = <-upgradeMarkerWatcherErrCh:
			returnedUpgradeMarkerWatcher = true
		case <-cpuLimitDone:
			// The controller has stopped.
			returnedCPULimit = true
			cpuLimitDone = nil
		case <-timeoutWait.C:
			var timeouts []string
			if !returnedRuntime {
				timeouts = []string{"no response from runtime manager"}
			}
			if !returnedConfig {
				timeouts = append(timeouts, "no response from config manager")
			}
			if !returnedVars {
				timeouts = append(timeouts, "no response from vars manager")
			}
			if !returnedOtel {
				timeouts = append(timeouts, "no response from otel manager")
			}
			if !returnedUpgradeMarkerWatcher {
				timeouts = append(timeouts, "no response from upgrade marker watcher")
			}
			if !returnedCPULimit {
				timeouts = append(timeouts, "no response from CPU limit controller")
			}
			timeoutStr := strings.Join(timeouts, ", ")
			errs = append(errs, fmt.Errorf("timeout while waiting for managers to shut down: %v", timeoutStr))
			break waitLoop
		}
	}
	if runtimeErr != nil && !errors.Is(runtimeErr, context.Canceled) {
		errs = append(errs, fmt.Errorf("runtime manager: %w", runtimeErr))
	}
	if configErr != nil && !errors.Is(configErr, context.Canceled) {
		errs = append(errs, fmt.Errorf("config manager: %w", configErr))
	}
	if varsErr != nil && !errors.Is(varsErr, context.Canceled) {
		errs = append(errs, fmt.Errorf("vars manager: %w", varsErr))
	}
	if otelErr != nil && !errors.Is(otelErr, context.Canceled) {
		errs = append(errs, fmt.Errorf("otel manager: %w", otelErr))
	}
	if upgradeMarkerWatcherErr != nil && !errors.Is(upgradeMarkerWatcherErr, context.Canceled) {
		errs = append(errs, fmt.Errorf("upgrade marker watcher: %w", upgradeMarkerWatcherErr))
	}
	return errors.Join(errs...)
}

type coordinatorComponentLog struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	OldState string `json:"old_state,omitempty"`
}

type coordinatorUnitLog struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	State    string `json:"state"`
	OldState string `json:"old_state,omitempty"`
}

func logBasedOnState(l *logger.Logger, state client.UnitState, msg string, args ...interface{}) {
	// Skipping one more stack frame in order to have correct file line set in the logger output while using this wrapper function
	l = logger.AddCallerSkip(l, 1)

	switch state {
	case client.UnitStateStarting:
		l.With(args...).Info(msg)
	case client.UnitStateConfiguring:
		l.With(args...).Info(msg)
	case client.UnitStateDegraded:
		l.With(args...).Warn(msg)
	case client.UnitStateHealthy:
		l.With(args...).Info(msg)
	case client.UnitStateFailed:
		l.With(args...).Error(msg)
	case client.UnitStateStopping:
		l.With(args...).Info(msg)
	case client.UnitStateStopped:
		l.With(args...).Info(msg)
	default:
		l.With(args...).Info(msg)
	}
}

func (c *Coordinator) unenroll(ctx context.Context, client fleetapiClient.Sender) error {
	unenrollCmd := internalfleetapi.NewAuditUnenrollCmd(c.agentInfo, client)
	unenrollReq := &internalfleetapi.AuditUnenrollRequest{
		Reason:    internalfleetapi.ReasonMigration,
		Timestamp: time.Now().UTC(),
	}
	unenrollResp, err := unenrollCmd.Execute(ctx, unenrollReq)
	if err != nil {
		c.logger.Warnf("failed to unenroll agent from original cluster: %v", err)
		return err
	}

	unenrollResp.Body.Close()
	return nil
}

func mergeFleetConfig(ctx context.Context, rawConfig *config.Config, store storage.Storage) (*configuration.Configuration, error) {
	reader, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("could not initialize config store: %w", err)
	}

	config, err := config.NewConfigFrom(reader)
	if err != nil {
		return nil, fmt.Errorf("fail to read configuration for the elastic-agent: %w", err)
	}

	// merge local configuration and configuration persisted from fleet.
	err = rawConfig.Merge(config)
	if err != nil {
		return nil, fmt.Errorf("fail to merge configuration for the elastic-agent: %w", err)
	}

	cfg, err := configuration.NewFromConfig(rawConfig)
	if err != nil {
		return nil, fmt.Errorf("fail to unpack configuration: %w", err)
	}

	// Fix up fleet.agent.id otherwise the fleet.agent.id is empty string
	if cfg.Settings != nil && cfg.Fleet != nil && cfg.Fleet.Info != nil && cfg.Fleet.Info.ID == "" {
		cfg.Fleet.Info.ID = cfg.Settings.ID
	}

	if err := cfg.Fleet.Valid(); err != nil {
		return nil, fmt.Errorf("fleet configuration is invalid: %w", err)
	}

	return cfg, nil
}

func computeEnrollOptions(ctx context.Context, cfgPath string, cfgFleetPath string) (enroll.EnrollOptions, error) {
	var options enroll.EnrollOptions
	rawCfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return options, fmt.Errorf("failed to load agent config: %w", err)
	}

	store, err := storage.NewEncryptedDiskStore(ctx, cfgFleetPath)
	if err != nil {
		return options, fmt.Errorf("error instantiating encrypted disk store: %w", err)
	}

	cfg, err := mergeFleetConfig(ctx, rawCfg, store)
	if err != nil {
		return options, fmt.Errorf("failed to merge agent fleet config: %w", err)
	}

	options = enroll.FromFleetConfig(cfg.Fleet)
	return options, nil
}

func (c *Coordinator) isContainerizedEnvironment() bool {
	return c.specs.Platform().OS == component.Container
}
