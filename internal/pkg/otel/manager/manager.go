// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package manager

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/open-telemetry/opentelemetry-collector-contrib/pkg/status"
	"go.opentelemetry.io/collector/confmap"
	"go.uber.org/zap"

	fbfeatures "github.com/elastic/beats/v7/libbeat/features"
	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/beats/v7/pkg/useragent"
	"github.com/elastic/elastic-agent-client/v7/pkg/client"

	otelcomponent "go.opentelemetry.io/collector/component"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	componentmonitoring "github.com/elastic/elastic-agent/internal/pkg/agent/application/monitoring/component"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	monitoringCfg "github.com/elastic/elastic-agent/internal/pkg/core/monitoring/config"
	"github.com/elastic/elastic-agent/internal/pkg/otel"
	"github.com/elastic/elastic-agent/internal/pkg/otel/translate"
	"github.com/elastic/elastic-agent/internal/pkg/otel/unitserver"
	"github.com/elastic/elastic-agent/internal/pkg/release"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/pkg/core/logger"
)

const (
	// CollectorStopTimeout is the duration to wait for the collector to stop. Note: this needs to be shorter
	// than 5 * time.Second (coordinator.managerShutdownTimeout) otherwise we might end up with a defunct process.
	CollectorStopTimeout = 3 * time.Second

	// CollectorLogFileName is the base name of the collector subprocess's own log file.
	CollectorLogFileName = "elastic-otel-collector"

	// elasticsearchAuthExtensionType is the type of the extension Fleet adds to agentless policies to
	// authenticate the Elasticsearch storage extension.
	elasticsearchAuthExtensionType = "elasticsearchauth"
	// elasticsearchStorageExtensionID is the ID of the storage extension the translator generates for the
	// Elasticsearch state store.
	elasticsearchStorageExtensionID = "elasticsearch_storage"

	// elasticMonitoringReceiverName is the component type name for the elastic monitoring receiver.
	elasticMonitoringReceiverName = "elasticmonitoringreceiver"
	// elasticMonitoringConnectorName is the component type name for the elastic monitoring connector.
	// The connector receives pdata.Metrics from the receiver and converts them to Beats-format pdata.Logs.
	elasticMonitoringConnectorName = "elasticmonitoringconnector"
	// elasticMonitoringProcessorName is the component type name for the elastic monitoring processor.
	// The processor aggregates and renames raw collector internal-telemetry metrics into a canonical
	// form; both the file exporter and the connector consume its output.
	elasticMonitoringProcessorName = "elasticmonitoringprocessor"
)

type collectorRecoveryTimer interface {
	// IsStopped returns true if the timer is stopped
	IsStopped() bool
	// Stop stops the timer
	Stop()
	// ResetInitial resets the timer to the initial interval
	ResetInitial() time.Duration
	// ResetNext resets the timer to the next interval
	ResetNext() time.Duration
	// C returns the timer channel
	C() <-chan time.Time
}

// OTelManager is a manager that manages the lifecycle of the OTel collector inside of the Elastic Agent.
type OTelManager struct {
	// collectorLogger is the base logger for the otel collector, and doesn't include any agent-specific fields.
	collectorLogger *logger.Logger
	managerLogger   *logger.Logger

	// errCh should only be used to send critical errors that will mark the entire elastic-agent as failed
	// if it's an issue with starting or running the collector those should not be critical errors, instead
	// they should be reported as failed components to the elastic-agent
	errCh chan error

	// Agent info for otel config generation
	agentInfo info.Agent

	healthCheckExtComponentID string
	collectorMetricsPort      int
	components                []component.Component

	// The current configuration that the OTel collector is using. In the case that
	// the mergedCollectorCfg is nil then the collector is not running.
	mergedCollectorCfg     *confmap.Conf
	mergedCollectorCfgHash []byte

	currentCollectorStatus *status.AggregateStatus
	currentComponentStates map[string]runtime.ComponentComponentState

	// Update channels for forwarding updates to the run loop
	updateCh chan ConfigUpdate

	// Status channels for reading status from the run loop
	collectorStatusCh chan *status.AggregateStatus
	componentStateCh  chan []runtime.ComponentComponentState

	// This mutex is used to protect access to attributes read outside the run loop. This happens when reading the
	// merged config and generating diagnostics.
	mx sync.RWMutex

	// doneChan is closed when Run is stopped to signal that any
	// pending update calls should be ignored.
	doneChan chan struct{}

	// recoveryTimer is used to restart the collector when it has errored.
	recoveryTimer collectorRecoveryTimer

	// recoveryRetries is the number of times the collector has been
	// restarted through the recovery timer.
	recoveryRetries atomic.Uint32

	// execution is used to invoke the collector into different execution modes
	execution collectorExecution

	proc collectorHandle

	// collectorRunErr is used to signal that the collector has exited.
	collectorRunErr chan error

	// stopTimeout is the timeout to wait for the collector to stop.
	stopTimeout time.Duration

	// collectorLogLevel is the log level the collector subprocess runs at.
	collectorLogLevel logp.Level

	// unitServer delivers units to receivers of components with control protocol
	// units. It starts with the first such component.
	unitServer        *unitserver.Server
	unitServerStarted bool
}

// NewOTelManager returns a OTelManager.
// If execFactory is nil, the default subprocess execution is used.
func NewOTelManager(
	managerLogger *logger.Logger,
	collectorLogLevel logp.Level,
	collectorLogger *logger.Logger,
	agentInfo info.Agent,
	agentCollectorConfig *configuration.CollectorConfig,
	grpcConfig *configuration.GRPCConfig,
	stopTimeout time.Duration,
	execFactory ExecutionFactory,
	enablePartialReload bool,
) (*OTelManager, error) {
	var exec collectorExecution
	var recoveryTimer collectorRecoveryTimer
	var err error

	hcUUID, err := uuid.NewV4()
	if err != nil {
		return nil, fmt.Errorf("cannot generate UUID: %w", err)
	}
	hcUUIDStr := hcUUID.String()

	// determine the otel collector metrics port
	collectorMetricsPort := 0
	collectorHealthCheckPort := 0
	if agentCollectorConfig != nil {
		if agentCollectorConfig.HealthCheckConfig.Endpoint != "" {
			collectorHealthCheckPort, err = agentCollectorConfig.HealthCheckConfig.Port()
			if err != nil {
				return nil, fmt.Errorf("invalid collector health check port: %w", err)
			}
		}
		if agentCollectorConfig.TelemetryConfig.Endpoint != "" {
			collectorMetricsPort, err = agentCollectorConfig.TelemetryConfig.Port()
			if err != nil {
				return nil, fmt.Errorf("invalid collector metrics port: %w", err)
			}
		}
	}

	componentType, err := otelcomponent.NewType(healthCheckExtensionName)
	if err != nil {
		return nil, fmt.Errorf("cannot create component type: %w", err)
	}
	healthCheckExtComponentID := otelcomponent.NewIDWithName(componentType, hcUUIDStr).String()

	// The unit server applies the control protocol settings of the runtime
	// manager's server.
	if grpcConfig == nil {
		return nil, errors.New("the control protocol settings are required")
	}
	unitServer, err := unitserver.New(managerLogger.Named("unit_server"), paths.OtelUnitsSocket(), agentInfo, grpcConfig.MaxMsgSize,
		unitserver.WithCheckinChunkingDisabled(grpcConfig.CheckinChunkingDisabled))
	if err != nil {
		return nil, fmt.Errorf("failed to create unit server: %w", err)
	}

	executable := filepath.Join(paths.Components(), collectorBinaryName)
	recoveryTimer = newRecoveryBackoff(100*time.Nanosecond, 10*time.Second, time.Minute)
	if execFactory == nil {
		execFactory = func(collectorPath string, healthCheckExtensionID string, healthCheckPort int) (collectorExecution, error) {
			return newSubprocessExecution(collectorPath, healthCheckExtensionID, healthCheckPort, enablePartialReload)
		}
	}
	exec, err = execFactory(executable, healthCheckExtComponentID, collectorHealthCheckPort)
	if err != nil {
		return nil, fmt.Errorf("failed to create execution: %w", err)
	}

	return &OTelManager{
		managerLogger:             managerLogger,
		collectorLogger:           collectorLogger,
		agentInfo:                 agentInfo,
		healthCheckExtComponentID: healthCheckExtComponentID,
		collectorMetricsPort:      collectorMetricsPort,
		errCh:                     make(chan error, 1), // holds at most one error
		collectorStatusCh:         make(chan *status.AggregateStatus, 1),
		// componentStateCh uses a buffer channel to ensure that no state transitions are missed and to prevent
		// any possible case of deadlock, 5 is used just to give a small buffer.
		componentStateCh:  make(chan []runtime.ComponentComponentState, 5),
		updateCh:          make(chan ConfigUpdate, 1),
		doneChan:          make(chan struct{}),
		execution:         exec,
		recoveryTimer:     recoveryTimer,
		collectorRunErr:   make(chan error, 1),
		stopTimeout:       stopTimeout,
		collectorLogLevel: collectorLogLevel,
		unitServer:        unitServer,
	}, nil
}

// Run runs the lifecycle of the manager.
func (m *OTelManager) Run(ctx context.Context) error {
	var err error
	m.proc = nil

	// collectorStatusCh is used internally by the otel collector to send status updates to the manager
	// this channel is buffered because it's possible for the collector to send a status update while the manager is
	// waiting for the collector to exit
	collectorStatusCh := make(chan *status.AggregateStatus, 1)
	forceFetchStatusCh := make(chan struct{}, 1)
	var unitServerStatusCh <-chan struct{}
	if m.unitServer != nil {
		unitServerStatusCh = m.unitServer.StatusChanged()
	}
	for {
		select {
		case <-ctx.Done():
			// signal that the run loop is ended to unblock any incoming update calls
			close(m.doneChan)

			m.recoveryTimer.Stop()
			// our caller context is cancelled so stop the collector and return
			// has exited.
			m.stopCollector()
			return ctx.Err()
		case <-m.recoveryTimer.C():
			m.recoveryTimer.Stop()

			if !m.collectorShouldRun() || m.collectorRunning() || ctx.Err() != nil {
				// no configuration, or the collector is already running, or the context
				// is cancelled.
				continue
			}

			// at this point no critical errors are occurring
			// any issues starting the collector are reporting in the status
			reportErr(ctx, m.errCh, nil)

			newRetries := m.recoveryRetries.Add(1)
			m.managerLogger.Infof("collector recovery restarting, total retries: %d", newRetries)
			err = m.startCollector(ctx, collectorStatusCh, m.collectorRunErr, forceFetchStatusCh)
			if err != nil {
				m.reportStartupErr(ctx, err)
			}
		case err = <-m.collectorRunErr:
			m.recoveryTimer.Stop()
			if err == nil {
				// err is nil means that the collector has exited cleanly without an error
				if m.collectorRunning() {
					// the collector is already running, no need to do anything
					continue
				}

				// no critical error from this point forward
				reportErr(ctx, m.errCh, nil)

				if !m.collectorShouldRun() {
					// no configuration then the collector should not be
					// running.
					continue
				}

				m.managerLogger.Warnf("collector exited without an error but a configuration was provided")

				// in this rare case the collector stopped running but a configuration was
				// provided and the collector stopped with a clean exit
				err = m.startCollector(ctx, collectorStatusCh, m.collectorRunErr, forceFetchStatusCh)
				if err != nil {
					m.reportStartupErr(ctx, err)
				}
			} else {
				// error occurred while running the collector, this occurs in the
				// case that the configuration is invalid once the collector is started
				// or the context for running the collector is cancelled.
				//
				// in the case that the configuration is invalid there is no reason to
				// try again as it will keep failing so we do not trigger a restart
				// pass the error to the errCh so the coordinator, unless it's a cancel error
				if !errors.Is(err, context.Canceled) {
					// report a startup error (this gets reported as status)
					m.reportStartupErr(ctx, err)
					// reset the restart timer to the next backoff
					recoveryDelay := m.recoveryTimer.ResetNext()
					m.managerLogger.Errorf("collector exited with error (will try to recover in %s): %v", recoveryDelay.String(), err)
				}
			}

		case cfgUpdate := <-m.updateCh:
			// we received a new configuration, thus stop the recovery timer
			// and reset the retry count
			m.recoveryTimer.Stop()
			m.recoveryRetries.Store(0)
			// The receiver config needs the connection info for the unit
			// server. The units themselves are only delivered once the
			// collector has its config.
			m.registerWithUnitServer(ctx, cfgUpdate.Components)

			mergedCfg, err := m.buildMergedConfig(cfgUpdate, m.agentInfo, m.managerLogger)
			if err != nil {
				// critical error, merging the configuration should always work
				reportErr(ctx, m.errCh, err)
				continue
			}

			// this is the only place where we mutate the internal config attributes, take a write lock for the duration
			m.mx.Lock()
			previousConfigHash := m.mergedCollectorCfgHash
			configChanged, configUpdateErr := m.maybeUpdateMergedConfig(mergedCfg)
			m.components = cfgUpdate.Components
			lvl, err := newLogLevelAfterConfigUpdate(cfgUpdate, mergedCfg)
			if err != nil {
				m.managerLogger.Warnf("failed to determine new log level: %s", err)
			} else {
				m.collectorLogLevel = lvl
			}
			m.mx.Unlock()

			if configUpdateErr != nil {
				m.managerLogger.Warn("failed to calculate hash of merged config, proceeding with update", zap.Error(configUpdateErr))
			}

			if configChanged {
				m.managerLogger.Debugf(
					"new config hash (%d) is different than the old config hash (%d), applying update",
					m.mergedCollectorCfgHash, previousConfigHash)
				applyErr := m.applyMergedConfig(ctx, collectorStatusCh, m.collectorRunErr, forceFetchStatusCh)
				// only report the error if we actually apply the update
				// otherwise, we could override an actual error with a nil in the channel when the collector
				// state doesn't actually change
				reportErr(ctx, m.errCh, applyErr)
			} else {
				m.managerLogger.Debugf(
					"new config hash (%d) is identical to the old config hash (%d), skipping update",
					m.mergedCollectorCfgHash, previousConfigHash)

				// there was a config update, but the hash hasn't changed.
				// Force fetch the latest collector status in case the user modified the output.status_reporting flag.
				//
				// drain the channel first
				select {
				case <-forceFetchStatusCh:
				default:
				}
				forceFetchStatusCh <- struct{}{}
			}

			// Deliver the units right after handing the collector its config,
			// so receivers only get the units of a config the collector was
			// given. The collector applies the config asynchronously, so a new
			// receiver may still connect before the units are delivered. It
			// then gets them as soon as they are.
			if m.unitServer != nil {
				m.unitServer.Update(controlProtocolComponents(cfgUpdate.Components))
			}

		case <-unitServerStatusCh:
			// The unit server changed what it applies to the component states
			// from the collector status. Those are only emitted with a collector
			// status, so have the collector report its status again. If the
			// collector isn't running, nothing is emitted, as its own status
			// covers the components.
			select {
			case <-forceFetchStatusCh:
			default:
			}
			forceFetchStatusCh <- struct{}{}

		case otelStatus := <-collectorStatusCh:
			err = m.reportOtelStatusUpdate(ctx, otelStatus)
			if err != nil {
				// critical error and not handling the status update correctly
				// can't properly report status if this fails, so we report it as critical
				reportErr(ctx, m.errCh, err)
			} else {
				// status update was able to be reporting clear any critical error
				reportErr(ctx, m.errCh, nil)
			}
		}
	}
}

// registerWithUnitServer registers the components with control protocol units
// with the unit server, so the connection info for their receivers is
// available, and starts the server for the first such component. The server is
// listening once this returns, so the receivers started by the following
// collector config can connect right away. If it fails to start, it keeps
// trying by itself.
func (m *OTelManager) registerWithUnitServer(ctx context.Context, components []component.Component) {
	if m.unitServer == nil {
		return
	}
	components = controlProtocolComponents(components)
	if !m.unitServerStarted && len(components) > 0 {
		// If the server can't start listening, it logs that and keeps trying.
		m.unitServer.Start(ctx)
		m.unitServerStarted = true
	}
	// The components are registered even if the server isn't running, as the
	// receiver config needs the connection info for them.
	m.unitServer.Register(components)
}

// controlProtocolComponents returns the components whose units are delivered to
// their receivers by the unit server.
func controlProtocolComponents(components []component.Component) []component.Component {
	var result []component.Component
	for _, comp := range components {
		if comp.UsesControlProtocolUnits() {
			result = append(result, comp)
		}
	}
	return result
}

// injectControlProtocolConnections gives the receivers of components with control
// protocol units the connection info for the unit server. The info is stable for
// the life of the component, so it doesn't change the receiver config on updates.
func (m *OTelManager) injectControlProtocolConnections(config *confmap.Conf, components []component.Component) error {
	if m.unitServer == nil {
		return nil
	}
	receivers := map[string]any{}
	for _, comp := range components {
		if !comp.UsesControlProtocolUnits() {
			continue
		}
		receiverID, err := translate.GetControlProtocolReceiverID(&comp)
		if err != nil {
			return err
		}
		info, err := m.unitServer.ConnectionInfo(comp.ID)
		if err != nil {
			return err
		}
		receivers[receiverID.String()] = map[string]any{
			"management": map[string]any{
				"agent": map[string]any{
					// The name makes diagnostics redact it: it holds a private key and token.
					"connection_secret": base64.StdEncoding.EncodeToString(info),
				},
			},
		}
	}
	if len(receivers) == 0 {
		return nil
	}
	return config.Merge(confmap.NewFromStringMap(map[string]any{"receivers": receivers}))
}

// Errors returns channel that can send an error that affects the state of the running agent.
func (m *OTelManager) Errors() <-chan error {
	return m.errCh
}

// PerformAction routes a Fleet action to the receiver instance backing
// com. The action is delivered  through the elasticdiagnostics extension
// over its Unix socket (seeotel.PerformActionExt); the receiver's
// registered action handler runs the action and this returns its result.
func (m *OTelManager) PerformAction(ctx context.Context, comp component.Component, unit component.Unit, name string, params map[string]interface{}) (map[string]interface{}, error) {
	return otel.PerformActionExt(ctx, comp.ID, name, params)
}

// collectorRunning checks if the otel collector is running.
func (m *OTelManager) collectorRunning() bool {
	return m.proc != nil && !m.proc.Stopped()
}

// collectorShouldRun checks if the otel collector should be running.
func (m *OTelManager) collectorShouldRun() bool {
	return m.mergedCollectorCfg != nil
}

// stopCollector stops the otel collector. This function is idempotent.
func (m *OTelManager) stopCollector() {
	if m.proc != nil {
		m.proc.Stop(m.stopTimeout)
		m.proc = nil
	}
}

// startCollector starts the otel collector. This function is not idempotent and will error if the collector is running.
func (m *OTelManager) startCollector(ctx context.Context,
	collectorStatusCh chan *status.AggregateStatus,
	collectorRunErr chan error,
	forceFetchStatusCh chan struct{},
) error {
	if m.collectorRunning() {
		return errors.New("tried to start otel collector, but it's already running")
	}
	proc, err := m.execution.startCollector(ctx, m.managerLogger, m.collectorLogger, m.collectorLogLevel,
		m.mergedCollectorCfg, collectorRunErr, collectorStatusCh, forceFetchStatusCh)
	if err != nil {
		// failed to create the collector (this is different then
		// it's failing to run). we do not retry creation on failure
		// as it will always fail. A new configuration is required for
		// it not to fail (a new configuration will result in the retry)
		// since this is a new configuration we want to start the timer
		// from the initial delay
		recoveryDelay := m.recoveryTimer.ResetNext()
		m.managerLogger.Errorf("collector exited with error (will try to recover in %s): %v", recoveryDelay.String(), err)
	} else {
		// all good at the moment (possible that it will fail)
		m.proc = proc
	}
	return err
}

// newLogLevelAfterConfigUpdate returns the manager log level after a configuration update, which can
// be the log level set directly in the collector configuration or if that is not set, the log level
// of the coordinator (the log level set in the Elastic Agent configuration).
func newLogLevelAfterConfigUpdate(cfgUpdate ConfigUpdate, mergedCfg *confmap.Conf) (logp.Level, error) {
	// Prefer the log level defined in the collector configuration to prioritize a user defined collector log level.
	if mergedCfg != nil && mergedCfg.IsSet("service::telemetry::logs::level") {
		if otelLevel, ok := mergedCfg.Get("service::telemetry::logs::level").(string); ok {
			return translate.OTelLevelToLogp(otelLevel)
		} else {
			return logp.DebugLevel, errors.New("service::telemetry::logs::level found but was not of type string")
		}
	} else {
		// Otherwise, use the log level set by the Elastic Agent configuration.
		return cfgUpdate.AgentLogLevel, nil
	}
}

// buildMergedConfig combines collector configuration with component-derived configuration.
func (m *OTelManager) buildMergedConfig(
	cfgUpdate ConfigUpdate,
	agentInfo info.Agent,
	logger *logp.Logger,
) (*confmap.Conf, error) {
	// Generate component otel config if there are components
	var componentOtelCfg *confmap.Conf
	if len(cfgUpdate.Components) > 0 {
		model := &component.Model{Components: cfgUpdate.Components}
		var err error
		componentOtelCfg, err = translate.GetOtelConfig(model, logger)
		if err != nil {
			return nil, fmt.Errorf("failed to generate otel config: %w", err)
		}
	}

	// If both configs are nil, return nil so the manager knows to stop the collector
	if componentOtelCfg == nil && cfgUpdate.CollectorConfig == nil {
		return nil, nil
	}

	// Conf.Merge deep-copies its source and re-flattens its destination, so every merge into a config with
	// thousands of receivers copies all of it. To pay for that at most once, the component config is not merged
	// into an empty config. It is built for this call only, so it is the base, and everything else (a handful of
	// small pieces) is merged into a separate overlay, which is merged into the base once at the end.
	// The overlay is built in the same order the pieces used to be merged into the base, and the base is the
	// lowest priority layer, so the result is the same.
	overlay := confmap.New()

	if componentOtelCfg != nil {
		if err := seedOverlay(overlay, componentOtelCfg); err != nil {
			return nil, fmt.Errorf("failed to seed the otel config overlay: %w", err)
		}

		if err := injectHeaderSetterExtension(overlay, agentInfo); err != nil {
			return nil, fmt.Errorf("failed to inject header setter extension: %w", err)
		}

		if err := m.injectControlProtocolConnections(overlay, cfgUpdate.Components); err != nil {
			return nil, fmt.Errorf("failed to inject control protocol connections: %w", err)
		}

		if mCfg := cfgUpdate.MonitoringConfig; mCfg != nil {
			if mCfg.Enabled && mCfg.MonitorMetrics {
				// Metrics monitoring is enabled, inject a receiver for the
				// collector's internal telemetry.
				if err := injectMonitoringReceiver(overlay, mCfg, agentInfo, cfgUpdate.Hostname, cfgUpdate.Components, logger); err != nil {
					return nil, fmt.Errorf("merging internal telemetry config: %w", err)
				}
			}
		}
	}

	// Merge with base collector config if it exists. mergeWithExtensions unions
	// the service::extensions lists so that component-generated extensions (e.g.
	// beatsauth) are not silently overwritten by the collector config's list.
	if cfgUpdate.CollectorConfig != nil {
		if err := mergeWithExtensions(overlay, cfgUpdate.CollectorConfig); err != nil {
			return nil, fmt.Errorf("failed to merge collector otel config: %w", err)
		}

		// Beat receivers set the agent metadata themselves, so only pipelines from the collector config need it.
		meta := newAgentMetadata(agentInfo, cfgUpdate.Hostname, cfgUpdate.AgentTags)
		if err := injectAgentMetadataProcessor(overlay, cfgUpdate.CollectorConfig, meta); err != nil {
			return nil, fmt.Errorf("failed to inject agent metadata processor: %w", err)
		}

		if componentOtelCfg != nil {
			if err := useElasticsearchAuthForStorage(overlay, componentOtelCfg, cfgUpdate.CollectorConfig, logger); err != nil {
				return nil, fmt.Errorf("failed to configure the Elasticsearch storage authenticator: %w", err)
			}
		}
	}

	if err := injectDiagnosticsExtension(overlay); err != nil {
		return nil, fmt.Errorf("failed to inject diagnostics: %w", err)
	}

	if err := injectMeterLifecycleExtension(overlay); err != nil {
		return nil, fmt.Errorf("failed to inject meter lifecycle extension: %w", err)
	}

	// if the otel log level is unset, use the most verbose level across agent and all units
	minLogLevel := component.MinLogLevel(cfgUpdate.AgentLogLevel, cfgUpdate.Components)
	if err := maybeInjectLogLevel(overlay, minLogLevel); err != nil {
		return nil, err
	}

	// Inject health check extension with port 0 as a placeholder. The actual port is resolved
	// per-start by the execution layer and passed to the collector via a CLI flag, where a
	// confmap converter overrides the placeholder with the real port.
	if err := injectHealthCheckV2Extension(overlay, m.healthCheckExtComponentID, 0); err != nil {
		return nil, fmt.Errorf("failed to inject health check extension: %w", err)
	}

	if err := addCollectorMetricsReader(overlay, m.collectorMetricsPort); err != nil {
		return nil, fmt.Errorf("failed to add collector metrics reader: %w", err)
	}

	if componentOtelCfg == nil {
		return overlay, nil
	}

	// This is a plain merge on purpose: the extensions in the overlay are already the union with the ones
	// in the base.
	if err := componentOtelCfg.Merge(overlay); err != nil {
		return nil, fmt.Errorf("failed to merge component otel config: %w", err)
	}
	return componentOtelCfg, nil
}

func useElasticsearchAuthForStorage(overlay, componentCfg, collectorCfg *confmap.Conf, logger *logp.Logger) error {
	storageKey := "extensions::" + elasticsearchStorageExtensionID
	if !componentCfg.IsSet(storageKey) {
		return nil
	}
	authID := elasticsearchAuthExtensionID(collectorCfg, logger)
	if authID == "" {
		return nil
	}
	// The overlay is merged into the component config last, so this authenticator replaces beatsauth.
	return mergeWithExtensions(overlay, confmap.NewFromStringMap(map[string]any{
		storageKey + "::auth::authenticator": authID,
		"service::extensions":                []any{authID},
	}))
}

// elasticsearchAuthExtensionID returns the ID of the only elasticsearchauth extension in config, or an empty ID
// if there is none or more than one.
func elasticsearchAuthExtensionID(config *confmap.Conf, logger *logp.Logger) string {
	extensions, _ := config.Get("extensions").(map[string]any)
	var ids []string
	for key := range extensions {
		var id otelcomponent.ID
		if err := id.UnmarshalText([]byte(key)); err == nil && id.Type().String() == elasticsearchAuthExtensionType {
			ids = append(ids, key)
		}
	}
	switch len(ids) {
	case 0:
		return ""
	case 1:
		return ids[0]
	default:
		slices.Sort(ids)
		logger.Warnf("The collector config has more than one %s extension (%s), the Elasticsearch storage uses the output credentials",
			elasticsearchAuthExtensionType, strings.Join(ids, ", "))
		return ""
	}
}

// seedOverlay copies the parts of the component config that the steps merging into the overlay read, so that
// they see what they would see when merging into the component config itself: the extensions, which
// mergeWithExtensions needs to order, the exporters, which the monitoring receiver looks at, and the collector
// telemetry, which the log level and the metrics readers depend on. They are small compared to the whole config.
func seedOverlay(overlay, componentCfg *confmap.Conf) error {
	seed := map[string]any{}
	extensions, err := serviceExtensionsList(componentCfg)
	if err != nil {
		return err
	}
	if extensions != nil {
		seed["service::extensions"] = extensions
	}
	for _, key := range []string{"exporters", "service::telemetry"} {
		if componentCfg.IsSet(key) {
			seed[key] = componentCfg.Get(key)
		}
	}
	return overlay.Merge(confmap.NewFromStringMap(seed))
}

// maybeInjectLogLevel adds the given log level to the collector config if it's not set.
func maybeInjectLogLevel(config *confmap.Conf, logplevel logp.Level) error {
	if config.IsSet("service::telemetry::logs::level") {
		return nil
	}
	level, err := translate.LogpLevelToOTel(logplevel)
	if err != nil {
		return fmt.Errorf("failed to translate log level: %s", logplevel)
	}
	if err := mergeWithExtensions(config, confmap.NewFromStringMap(map[string]any{"service::telemetry::logs::level": level})); err != nil {
		return fmt.Errorf("failed to set log level in otel config: %w", err)
	}
	return nil
}

// injectMeterLifecycleExtension forces on the extension that releases a
// component's meters when it stops. Without it the collector retains the meters
// of every receiver generation under partial reload; see
// internal/edot/extensions/meterlifecycle.
func injectMeterLifecycleExtension(config *confmap.Conf) error {
	return mergeWithExtensions(config, confmap.NewFromStringMap(map[string]any{
		"extensions": map[string]any{
			"elastic_meter_lifecycle": map[string]any{},
		},
		"service": map[string]any{
			"extensions": []any{"elastic_meter_lifecycle"},
		},
	}))
}

func injectDiagnosticsExtension(config *confmap.Conf) error {
	return mergeWithExtensions(config, confmap.NewFromStringMap(map[string]any{
		"extensions": map[string]any{
			"elastic_diagnostics": map[string]any{
				"endpoint": paths.DiagnosticsExtensionSocket(),
			},
		},
		"service": map[string]any{
			"extensions": []any{"elastic_diagnostics"},
		},
	}))
}

func injectHeaderSetterExtension(config *confmap.Conf, agentInfo info.Agent) error {
	extensionName := fmt.Sprintf("%s/%s", "headers_setter", translate.OtelNamePrefix)
	return mergeWithExtensions(config, confmap.NewFromStringMap(map[string]any{
		"extensions": map[string]any{
			extensionName: map[string]any{
				"headers": []any{
					map[string]any{
						"action": "upsert",
						"key":    "User-Agent",
						"value":  generateUserAgent(agentInfo),
					},
				},
			},
		},
		"service": map[string]any{
			"extensions": []any{extensionName},
		},
	}))
}

// generateUserAgent builds the User-Agent the same way libbeat's Beat.GenerateUserAgent does.
func generateUserAgent(agentInfo info.Agent) string {
	// A standalone Elastic Agent maps to "Unmanaged": in libbeat's terms, "Standalone"
	// means a Beat that is not running under Elastic Agent at all.
	mode := useragent.AgentManagementModeManaged
	if agentInfo.IsStandalone() {
		mode = useragent.AgentManagementModeUnmanaged
	}

	unprivileged := useragent.AgentUnprivilegedModePrivileged
	if agentInfo.Unprivileged() {
		unprivileged = useragent.AgentUnprivilegedModeUnprivileged
	}

	var uaOpts []string
	if fbfeatures.IsElasticsearchStateStoreEnabled() {
		uaOpts = append(uaOpts, "agentless")
	}

	return useragent.UserAgentWithBeatTelemetry("Agent", agentInfo.Version(), mode, unprivileged, release.FIPSDistribution(), uaOpts...)
}

func monitoringEventTemplate(monitoring *monitoringCfg.MonitoringConfig, agentInfo info.Agent, hostname string) map[string]any {
	namespace := "default"
	if monitoring.Namespace != "" {
		namespace = monitoring.Namespace
	}

	result := map[string]any{
		"data_stream": map[string]any{
			"dataset":   "elastic_agent.elastic_agent",
			"namespace": namespace,
			"type":      "metrics",
		},
		"event": map[string]any{
			"dataset": "elastic_agent.elastic_agent",
		},
		"elastic_agent": map[string]any{
			"id":       agentInfo.AgentID(),
			"process":  "elastic-otel-collector",
			"snapshot": agentInfo.Snapshot(),
			"version":  agentInfo.Version(),
		},
		"agent": map[string]any{
			"id":      agentInfo.AgentID(),
			"version": agentInfo.Version(),
		},
		"component": map[string]any{
			"binary": "elastic-otel-collector",
			"id":     "elastic-otel-collector",
		},
		"metricset": map[string]any{
			"name": "stats",
		},
	}

	if hostname != "" {
		result["agent"].(map[string]any)["name"] = hostname
		result["host"] = map[string]any{
			"hostname": hostname,
		}
	}

	return result
}

func monitoringInputEventTemplate(monitoring *monitoringCfg.MonitoringConfig, agentInfo info.Agent, hostname string) map[string]any {
	tmpl := monitoringEventTemplate(monitoring, agentInfo, hostname)
	tmpl["data_stream"] = map[string]any{
		"dataset":   "elastic_agent.filebeat_input",
		"namespace": tmpl["data_stream"].(map[string]any)["namespace"],
		"type":      "metrics",
	}
	tmpl["event"] = map[string]any{
		"dataset": "elastic_agent.filebeat_input",
	}
	return tmpl
}

// exporterIDToOutputNameLookup compiles the mapping from raw collector
// exporter IDs to the policy output names that generated them, so internal
// telemetry monitoring can associate metrics with the user-defined name.
func exporterIDToOutputNameLookup(components []component.Component) (map[string]string, error) {
	lookup := map[string]string{}
	for _, comp := range components {
		exporterType, err := translate.OutputTypeToExporterType(comp.OutputType)
		if err != nil {
			return nil, err
		}
		exporterID := translate.GetExporterID(exporterType, comp.OutputName)
		// There may be collisions since multiple components can be generated
		// from the same output, but this is fine since they will all have
		// the same name as well.
		lookup[exporterID.String()] = fmt.Sprintf("%v-%v", exporterType, comp.OutputName)
	}
	return lookup, nil
}

// internalTelemetryDiagnosticsFileName is the filename for the diagnostics file.
// It is written to paths.BuildLogs() so that it sits alongside the
// other elastic-agent log files and is automatically included in diagnostics bundles.
// The file contains uncompressed OTLP JSON records (one per line). Plain NDJSON is
// used here deliberately: the diagnostics collector packages files into a zip archive
// using deflate, and repetitive JSON compresses to roughly 4% of its original size —
// far better than the ~94% stored size of a pre-zstd file. Keeping the file
// uncompressed also makes individual records immediately readable with standard tools.
const internalTelemetryDiagnosticsFileName = "elastic-agent-metrics.ndjson"

// defaultDiagnosticsFileSizeMB is the max size in megabytes for the internal telemetry
// diagnostics file.
const defaultDiagnosticsFileSizeMB = 10

// findMonitoringExporterID returns the ID of the exporter generated from the
// monitoring output, whichever supported output type it is.
func findMonitoringExporterID(config *confmap.Conf) (string, bool) {
	exporters, ok := config.Get("exporters").(map[string]any)
	if !ok {
		return "", false
	}
	for _, outputType := range translate.OtelSupportedOutputTypes {
		exporterType, err := translate.OutputTypeToExporterType(outputType)
		if err != nil {
			continue
		}
		exporterID := translate.GetExporterID(exporterType, componentmonitoring.MonitoringOutput).String()
		if _, found := exporters[exporterID]; found {
			return exporterID, true
		}
	}
	return "", false
}

func injectMonitoringReceiver(
	config *confmap.Conf,
	monitoring *monitoringCfg.MonitoringConfig,
	agentInfo info.Agent,
	hostname string,
	components []component.Component,
	logger *logp.Logger,
) error {
	// Check whether OTel-based monitoring is configured. It produces an exporter
	// named "monitoring", of the monitoring output's type, that the internal
	// telemetry pipeline can share.
	exporterID, monitoringExporterFound := findMonitoringExporterID(config)

	outputNameLookup, err := exporterIDToOutputNameLookup(components)
	if err != nil {
		return fmt.Errorf("couldn't map exporter IDs to output names: %w", err)
	}

	receiverType := otelcomponent.MustNewType(elasticMonitoringReceiverName)
	connectorType := otelcomponent.MustNewType(elasticMonitoringConnectorName)
	receiverName := "internal-telemetry-monitoring"
	receiverID := translate.GetReceiverID(receiverType, receiverName).String()

	diagName := translate.OtelNamePrefix + receiverName
	connectorID := otelcomponent.NewIDWithName(connectorType, diagName).String()
	monitoringProcessorType := otelcomponent.MustNewType(elasticMonitoringProcessorName)
	monitoringProcessorID := otelcomponent.NewIDWithName(monitoringProcessorType, diagName).String()
	metricsPipelineID := "metrics/" + translate.OtelNamePrefix + receiverName
	logsPipelineID := "logs/" + translate.OtelNamePrefix + receiverName

	// Build a file exporter for writing internal telemetry to disk as a diagnostics
	// artifact. The file is written to the default logs directory.
	// Records are written as plain OTLP JSON (one record per line). No compression.
	// This data format compresses very well, so impact on diagnostics is minimal.
	fileExporterID := otelcomponent.NewIDWithName(otelcomponent.MustNewType("file"), diagName).String()
	diagFilePath := filepath.Join(paths.BuildLogs(), internalTelemetryDiagnosticsFileName)

	// The metrics pipeline always writes to the file exporter (for diagnostics in
	// proper OTel metrics format). When OTel-based monitoring is also configured,
	// the connector is included as an additional exporter so that metrics are
	// converted to Beats-format logs and forwarded to the monitoring output.
	metricsPipelineExporters := []string{fileExporterID}
	if monitoringExporterFound {
		metricsPipelineExporters = append(metricsPipelineExporters, connectorID)
	}
	metricsPipelineCfg := map[string]any{
		"receivers":  []string{receiverID},
		"processors": []string{monitoringProcessorID},
		"exporters":  metricsPipelineExporters,
	}

	collectorCfg := map[string]any{
		"receivers": map[string]any{
			receiverID: map[string]any{
				"interval": monitoring.MetricsPeriod,
			},
		},
		"processors": map[string]any{
			monitoringProcessorID: map[string]any{
				"exporter_names": outputNameLookup,
			},
		},
		"exporters": map[string]any{
			fileExporterID: map[string]any{
				"path":   diagFilePath,
				"format": "json",
				"rotation": map[string]any{
					"max_megabytes": defaultDiagnosticsFileSizeMB,
					"max_backups":   1,
				},
			},
		},
		"service": map[string]any{
			"pipelines": map[string]any{
				metricsPipelineID: metricsPipelineCfg,
			},
		},
	}

	// When OTel-based monitoring is configured, add the connector and a logs
	// pipeline so that metrics are converted to Beats-format monitoring events
	// and forwarded to the monitoring output.
	if monitoringExporterFound {
		logsPipelineCfg := map[string]any{
			"receivers": []string{connectorID},
			"exporters": []string{exporterID},
		}

		// Find the monitoring output component so per-output default_processors
		// config is respected alongside the global flags. All monitoring components
		// share the same output, so which one is found first does not matter; the
		// processor list itself is always the generic, beat-agnostic one.
		var monitoringComp *component.Component
		for i := range components {
			if components[i].OutputName == componentmonitoring.MonitoringOutput {
				monitoringComp = &components[i]
				break
			}
		}
		defaultProcessors, err := translate.EffectiveDefaultMonitoringProcessors(monitoringComp)
		if err != nil {
			return fmt.Errorf("could not get effective default processors for monitoring: %w", err)
		}
		if len(defaultProcessors) > 0 {
			// Named after its config, so it is shared with any component pipeline that
			// runs the same default processors.
			processorID, processorCfg, err := translate.BeatProcessor(defaultProcessors)
			if err != nil {
				return err
			}
			collectorCfg["processors"].(map[string]any)[processorID.String()] = processorCfg
			logsPipelineCfg["processors"] = []string{processorID.String()}
		}
		// A Kafka output with a dynamic topic gets a transform processor that sets
		// the topic attribute the exporter routes on. Without it, monitoring events
		// would go to the exporter's default topic.
		topicProcessorID := translate.GetTransformProcessorID(componentmonitoring.MonitoringOutput).String()
		if processors, ok := config.Get("processors").(map[string]any); ok {
			if _, found := processors[topicProcessorID]; found {
				pipelineProcessors, _ := logsPipelineCfg["processors"].([]string)
				logsPipelineCfg["processors"] = append(pipelineProcessors, topicProcessorID)
			}
		}
		collectorCfg["connectors"] = map[string]any{
			connectorID: map[string]any{
				"event_template":       monitoringEventTemplate(monitoring, agentInfo, hostname),
				"input_event_template": monitoringInputEventTemplate(monitoring, agentInfo, hostname),
			},
		}
		collectorCfg["service"].(map[string]any)["pipelines"].(map[string]any)[logsPipelineID] = logsPipelineCfg
	}

	return mergeWithExtensions(config, confmap.NewFromStringMap(collectorCfg))
}

func (m *OTelManager) applyMergedConfig(
	ctx context.Context,
	collectorStatusCh chan *status.AggregateStatus,
	collectorRunErr chan error,
	forceFetchStatusCh chan struct{},
) error {
	// No configuration, the collector should not be running.
	if !m.collectorShouldRun() {
		m.stopCollector()
		return nil
	}

	// We have a configuration, need to apply it.

	// Collector isn't running yet, start it.
	if !m.collectorRunning() {
		err := m.startCollector(ctx, collectorStatusCh, collectorRunErr, forceFetchStatusCh)
		if err != nil {
			// this is a new configuration, so reset the recovery timer
			m.recoveryTimer.ResetInitial()
		}
		return err
	}

	// Collector is running, update the configuration.

	// If we changed the log level, we need to restart the collector, as our loggers read directly from the collector's
	// stdout and stderr.
	if m.proc.LogLevel() != m.collectorLogLevel {
		m.stopCollector()
		err := m.startCollector(ctx, collectorStatusCh, collectorRunErr, forceFetchStatusCh)
		if err != nil {
			// this is a new configuration, so reset the recovery timer
			m.recoveryTimer.ResetInitial()
		}
		return err
	}

	// Normal config update
	if err := m.proc.UpdateConfig(m.mergedCollectorCfg); err != nil {
		return fmt.Errorf("collector config reload failed: %w", err)
	}

	return nil
}

// ConfigUpdate contains the coordinator inputs for rendering the collector configuration.
type ConfigUpdate struct {
	CollectorConfig  *confmap.Conf
	MonitoringConfig *monitoringCfg.MonitoringConfig
	AgentLogLevel    logp.Level
	Components       []component.Component
	Hostname         string
	// AgentTags are the agent tags added to logs from the collector config. The coordinator sets them, as they
	// change at runtime, and only when the include_tags_in_events feature is enabled.
	AgentTags []string
}

// Update sends collector configuration and component updates to the manager's run loop.
func (m *OTelManager) Update(cfgUpdate ConfigUpdate) {
	// we care only about the latest config update
	select {
	case <-m.updateCh:
	case <-m.doneChan:
		return
	default:
	}

	select {
	case m.updateCh <- cfgUpdate:
	case <-m.doneChan:
		// Manager is shutting down, ignore the update
	}
}

// WatchCollector returns a read-only channel that provides collector status updates.
func (m *OTelManager) WatchCollector() <-chan *status.AggregateStatus {
	return m.collectorStatusCh
}

// WatchComponents returns a read-only channel that provides component state updates.
func (m *OTelManager) WatchComponents() <-chan []runtime.ComponentComponentState {
	return m.componentStateCh
}

func (m *OTelManager) MergedOtelConfig() *confmap.Conf {
	m.mx.RLock()
	defer m.mx.RUnlock()
	return m.mergedCollectorCfg
}

// handleOtelStatusUpdate processes status updates from the underlying OTelManager.
// This method extracts component states from the aggregate status, updates internal state tracking,
// and prepares component state updates for distribution to watchers.
// Returns component state updates and any error encountered during processing.
func (m *OTelManager) handleOtelStatusUpdate(otelStatus *status.AggregateStatus) ([]runtime.ComponentComponentState, error) {
	// Remove agent managed extensions from the status report
	if otelStatus != nil {
		if extensionsMap, exists := otelStatus.ComponentStatusMap["extensions"]; exists {
			for extensionKey := range extensionsMap.ComponentStatusMap {
				switch {
				case strings.HasPrefix(extensionKey, "extension:beatsauth"):
					delete(extensionsMap.ComponentStatusMap, extensionKey)
				case strings.HasPrefix(extensionKey, "extension:elastic_diagnostics"):
					delete(extensionsMap.ComponentStatusMap, extensionKey)
				case extensionKey == "extension:"+m.healthCheckExtComponentID:
					delete(extensionsMap.ComponentStatusMap, extensionKey)
				case strings.HasPrefix(extensionKey, "extension:kafkapartitioner"):
					delete(extensionsMap.ComponentStatusMap, extensionKey)
				}
			}

			if len(extensionsMap.ComponentStatusMap) == 0 {
				delete(otelStatus.ComponentStatusMap, "extensions")
			}
		}
	}

	otelStatus, err := translate.MaybeMuteExporterStatus(otelStatus, m.components)
	if err != nil {
		return nil, fmt.Errorf("failed to mute exporter states from otel status: %w", err)
	}

	// Extract component states from otel status
	componentStates, err := translate.GetAllComponentStates(otelStatus, m.components)
	if err != nil {
		return nil, fmt.Errorf("failed to extract component states: %w", err)
	}

	// Drop component state information from otel status
	finalStatus, err := translate.DropComponentStateFromOtelStatus(otelStatus)
	if err != nil {
		return nil, fmt.Errorf("failed to drop component state from otel status: %w", err)
	}

	// Update the current collector status to the cleaned status (after dropping component states)
	m.currentCollectorStatus = finalStatus

	if m.unitServer != nil {
		// Whether receivers get their units from the unit server doesn't show
		// in the collector status.
		m.unitServer.ApplyStatus(componentStates)
	}

	// Handle component state updates
	return m.processComponentStates(componentStates), nil
}

// reportStartupErr maps this error to the *status.AggregateStatus.
// this is done by parsing the `m.mergedCollectorCfg` and converting it into the best effort *status.AggregateStatus.
func (m *OTelManager) reportStartupErr(ctx context.Context, err error) {
	criticalErr := func(err error) error {
		otelStatus, statusErr := otelConfigToStatus(m.mergedCollectorCfg, err)
		if statusErr != nil {
			return statusErr
		}
		if otelStatus == nil {
			// status is nil, so we've already shut down, no reason to report the error, but we should log it
			m.managerLogger.Warnf("otel collector shut down with error: %v", err)
		}
		return m.reportOtelStatusUpdate(ctx, otelStatus)
	}(err)
	if criticalErr != nil {
		// critical error occurred
		reportErr(ctx, m.errCh, fmt.Errorf("failed to report startup error: %w", criticalErr))
	} else {
		// no error reporting (clear critical)
		reportErr(ctx, m.errCh, nil)
	}
}

// reportOtelStatusUpdate processes status updates from the underlying otel collector and reports separate collector
// and component state updates to the external watch channels.
func (m *OTelManager) reportOtelStatusUpdate(ctx context.Context, otelStatus *status.AggregateStatus) error {
	componentUpdates, err := m.handleOtelStatusUpdate(otelStatus)
	if err != nil {
		return err
	}
	reportCollectorStatus(ctx, m.collectorStatusCh, m.currentCollectorStatus)
	m.reportComponentStateUpdates(ctx, componentUpdates)
	return nil
}

// processComponentStates updates the internal component state tracking and handles cleanup
// of components that are no longer in the configuration. This method ensures that removed
// components are properly marked as STOPPED even if no explicit stop event was received.
func (m *OTelManager) processComponentStates(componentStates []runtime.ComponentComponentState) []runtime.ComponentComponentState {
	// Drop component states which don't exist in the configuration anymore
	// we need to do this because we aren't guaranteed to receive a STOPPED state when the component is removed
	componentIds := make(map[string]bool)
	for _, componentState := range componentStates {
		componentIds[componentState.Component.ID] = true
	}
	for id, comp := range m.currentComponentStates {
		if _, ok := componentIds[id]; !ok {
			// this component is not in the configuration anymore, emit a fake STOPPED state
			componentStates = append(componentStates, runtime.ComponentComponentState{
				Component: comp.Component,
				State: runtime.ComponentState{
					State: client.UnitStateStopped,
				},
			})
		}
	}

	// update the current state
	m.currentComponentStates = make(map[string]runtime.ComponentComponentState)
	for _, componentState := range componentStates {
		if componentState.State.State == client.UnitStateStopped {
			delete(m.currentComponentStates, componentState.Component.ID)
		} else {
			m.currentComponentStates[componentState.Component.ID] = componentState
		}
	}

	return componentStates
}

// maybeUpdateMergedConfig updates the merged config if it's different from the current value. It checks this by
// calculating a hash and comparing. It returns a value indicating if the configuration was updated.
// If an error is encountered when calculating the hash, this will always be true.
func (m *OTelManager) maybeUpdateMergedConfig(mergedCfg *confmap.Conf) (updated bool, err error) {
	// if we get an error here, we just proceed with the update, worst that can happen is that we reload unnecessarily
	mergedCfgHash, err := calculateConfmapHash(mergedCfg)
	previousConfigHash := m.mergedCollectorCfgHash

	m.mergedCollectorCfg = mergedCfg
	m.mergedCollectorCfgHash = mergedCfgHash
	return !bytes.Equal(mergedCfgHash, previousConfigHash) || err != nil, err
}

// reportComponentStateUpdates sends component state updates to the component watch channel. It is synchronous and
// blocking - the update must be received before this function returns. We are not allowed to drop older updates
// in favor of newer ones here, as the coordinator expected incremental updates.
func (m *OTelManager) reportComponentStateUpdates(ctx context.Context, componentUpdates []runtime.ComponentComponentState) {
	select {
	case m.componentStateCh <- componentUpdates:
	case <-ctx.Done():
		// Manager is shutting down, ignore the update
		return
	}
}

// calculateConfmapHash calculates a hash of a given configuration. It's optimized for speed, which is why it
// json encodes the values directly into a xxhash instance, instead of converting to a map[string]any first.
func calculateConfmapHash(conf *confmap.Conf) ([]byte, error) {
	if conf == nil {
		return nil, nil
	}

	h := fnv.New128()
	// We encode the configuration to json instead of yaml, because it's simpler and more performant.
	// In general otel configuration can be marshalled to any format supported by koanf, but the confmap
	// API doesn't expose this. This is why the small workaround below to avoid converting to a Go map is necessary.
	encoder := json.NewEncoder(h)

	for _, key := range conf.AllKeys() { // this is a sorted list, so the output is consistent
		if err := encoder.Encode(key); err != nil {
			return nil, err
		}
		if err := encoder.Encode(conf.Get(key)); err != nil {
			return nil, err
		}
	}

	return h.Sum(nil), nil
}
