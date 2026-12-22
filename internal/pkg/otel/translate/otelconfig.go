// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package translate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	koanfmaps "github.com/knadh/koanf/maps"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"

	"github.com/elastic/beats/v7/pkg/logp"

	otelcomponent "go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/pipeline"

	fbfeatures "github.com/elastic/beats/v7/libbeat/features"
	"github.com/elastic/beats/v7/pkg/config"
	"github.com/elastic/beats/v7/x-pack/libbeat/management"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/diagnostics"
	"github.com/elastic/elastic-agent/internal/pkg/hostinfo"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/features"
)

// This is a prefix we add to all names of Otel entities in the configuration. Its purpose is to avoid collisions with
// user-provided configuration
const (
	OtelNamePrefix                        = "_agent-component/"
	BeatsAuthExtensionType                = "beatsauth"
	outputOtelOverrideFieldName           = "otel"
	outputOtelOverrideExporterFieldName   = "exporter"
	outputOtelOverrideExtensionsFieldName = "extensions"
	elasticsearchStateStoreExtensionName  = "elasticsearch_storage"
	// SingleReceiverStreamID is the placeholder stream ID used in receiver names for
	// components with single_receiver: true, so that all receiver names uniformly have
	// the form "<comp.ID>/<streamID>" regardless of how many receivers a component has.
	SingleReceiverStreamID = "single"
	// NoEnabledStreamsReceiverType is the receiver type used in place of a component's
	// normal receivers when it has no enabled streams. The OTel collector rejects a
	// pipeline with zero receivers, so a no-op receiver keeps the pipeline valid
	// (and the component healthy, collecting no data) instead of crashing the collector.
	NoEnabledStreamsReceiverType = "nop"
	// noEnabledStreamsMessage is the status message reported for a component, and its input
	// units, whose policy has no enabled streams.
	noEnabledStreamsMessage = "Component has no enabled streams, no data will be collected"
)

// ComponentIDFromReceiverName extracts the elastic-agent component ID from an
// OTel receiver/component name of the form
// "<receiverType>/OtelNamePrefix<comp.ID>/<streamID>". All "/" characters are
// literal string delimiters, not filesystem path separators, so this is
// consistent across platforms including Windows. It returns false if name
// does not contain OtelNamePrefix.
//
// comp.ID is extracted as the segment between OtelNamePrefix and the next
// "/". This is exact and unambiguous for normal IDs. Both comp.ID and
// streamID are user-supplied (from the policy input "id" field), so either
// could contain "/" — making the result ambiguous in that case. Callers
// should treat such IDs as a known limitation.
func ComponentIDFromReceiverName(name string) (string, bool) {
	parts := strings.SplitN(name, OtelNamePrefix, 2)
	if len(parts) != 2 {
		return "", false
	}
	compID, _, _ := strings.Cut(parts[1], "/")
	if decoded, err := DecodeNameSegment(compID); err == nil {
		return decoded, true
	}
	return compID, true
}

type (
	// exporter translation logic takes output config, output name, logger
	// and returns exporter config, processor config (if any), extension config (if any) and error
	exporterConfigTranslationFunc func(*config.C, string, *logp.Logger) (map[string]any, map[string]any, map[string]any, error)
)

var (
	OtelSupportedOutputTypes         = []string{"elasticsearch", "logstash", "kafka"}
	configTranslationFuncForExporter = map[otelcomponent.Type]exporterConfigTranslationFunc{
		otelcomponent.MustNewType("elasticsearch"): ESToOTelConfig,
		otelcomponent.MustNewType("logstash"):      LogstashToOTelConfig,
		otelcomponent.MustNewType("kafka"):         KafkaToOTelConfig,
	}
)

// GetOtelConfig returns the Otel collector configuration for the given component model.
// All added component and pipelines names are prefixed with OtelNamePrefix.
// Unsupported components are quietly ignored.
func GetOtelConfig(
	model *component.Model,
	logger *logp.Logger,
) (*confmap.Conf, error) {
	components := getSupportedComponents(logger, model)
	if len(components) == 0 {
		return nil, nil
	}
	// otelConfig is the config of the first component, followed by the merged configs of the rest. Conf.Merge
	// deep-copies its source and re-flattens its destination, which is expensive for a config with thousands of
	// receivers, so the first component's config is used as the base instead of being merged into an empty Conf.
	// It is newly built by getCollectorConfigForComponent, so we own it.
	var otelConfig *confmap.Conf
	extensions := map[string]bool{} // we have to manually handle extensions because otel does not merge lists, it overrides them. This is a known issue: see https://github.com/open-telemetry/opentelemetry-collector/issues/8754

	for _, comp := range components {
		componentConfig, compErr := getCollectorConfigForComponent(comp, logger)
		if compErr != nil {
			return nil, compErr
		}

		// save the extensions, we deduplicate and add this list at the end
		if componentConfig.IsSet("service::extensions") {
			for _, extension := range componentConfig.Get("service::extensions").([]any) {
				extensionName := extension.(string)
				extensions[extensionName] = true
			}
		}

		if otelConfig == nil {
			otelConfig = componentConfig
			continue
		}

		// the assumption here is that each component will define its own receivers, and the shared exporters
		// will be merged
		mergeErr := otelConfig.Merge(componentConfig)
		if mergeErr != nil {
			return nil, fmt.Errorf("error merging otel config for component %s: %w", comp.ID, mergeErr)
		}
	}

	if len(extensions) != 0 {
		// create a deduplicated extensions lists in a deterministic order
		extensionsSlice := slices.Sorted(maps.Keys(extensions))
		// for consistency, we set this back as a slice of any
		untypedExtensions := make([]any, len(extensionsSlice))
		for i, ext := range extensionsSlice {
			untypedExtensions[i] = ext
		}
		// A single component already defines its extensions in this order, and merging would copy the whole
		// config to write the list it already has.
		if current, _ := otelConfig.Get("service::extensions").([]any); !slices.Equal(current, untypedExtensions) {
			extensionsConf := confmap.NewFromStringMap(map[string]any{"service::extensions": untypedExtensions})
			err := otelConfig.Merge(extensionsConf)
			if err != nil {
				return nil, fmt.Errorf("error merging otel extensions: %w", err)
			}
		}
	}

	return otelConfig, nil
}

func LogpLevelToOTel(lvl logp.Level) (string, error) {
	switch lvl {
	case logp.DebugLevel:
		return "DEBUG", nil
	case logp.InfoLevel:
		return "INFO", nil
	case logp.WarnLevel:
		return "WARN", nil
	case logp.ErrorLevel:
		return "ERROR", nil
	default:
		return "UNKNOWN", fmt.Errorf("unknown logp level: %s", lvl)
	}
}

func OTelLevelToLogp(lvl string) (logp.Level, error) {
	switch strings.ToUpper(lvl) {
	case "DEBUG":
		return logp.DebugLevel, nil
	case "INFO":
		return logp.InfoLevel, nil
	case "WARN":
		return logp.WarnLevel, nil
	case "ERROR":
		return logp.ErrorLevel, nil
	default:
		return logp.Level(-128), fmt.Errorf("unknown otel level: %s", lvl)
	}
}

// VerifyComponentIsOtelSupported verifies that the given component can be run in an Otel Collector. It returns an error
// indicating what the problem is, if it can't.
func VerifyComponentIsOtelSupported(comp *component.Component) error {
	if !slices.Contains(OtelSupportedOutputTypes, comp.OutputType) {
		return fmt.Errorf("unsupported output type: %s", comp.OutputType)
	}

	// Only the output config can be unsupported; translating the inputs too is expensive for components with many inputs.
	exporterType, err := OutputTypeToExporterType(comp.OutputType)
	if err != nil {
		return err
	}
	_, _, _, _, compErr := getExporterConfigForComponent(comp, exporterType, logp.NewNopLogger())
	if errors.Is(compErr, errors.ErrUnsupported) {
		return fmt.Errorf("unsupported configuration for %s: %w", comp.ID, compErr)
	}

	return nil
}

// VerifyOutputIsOtelSupported verifies that the given output can be converted into an Otel Collector exporter. It
// returns an error indicating what the problem is, if it can't.
func VerifyOutputIsOtelSupported(outputType string, outputCfg map[string]any) error {
	if !slices.Contains(OtelSupportedOutputTypes, outputType) {
		return fmt.Errorf("unsupported output type: %s", outputType)
	}
	exporterType, err := OutputTypeToExporterType(outputType)
	if err != nil {
		return err
	}

	outputCfgC, err := config.NewConfigFrom(outputCfg)
	if err != nil {
		return err
	}

	_, _, _, err = OutputConfigToExporterConfig(logp.NewNopLogger(), exporterType, outputCfgC, "")
	if errors.Is(err, errors.ErrUnsupported) {
		return fmt.Errorf("unsupported configuration for %s: %w", outputType, err)
	}

	return nil
}

// getSupportedComponents returns components from the given model that can be run in an Otel Collector.
func getSupportedComponents(logger *logp.Logger, model *component.Model) []*component.Component {
	var supportedComponents []*component.Component

	for _, comp := range model.Components {
		if err := VerifyComponentIsOtelSupported(&comp); err == nil {
			supportedComponents = append(supportedComponents, &comp)
		} else {
			logger.Errorf("unsupported component %s submitted to otel manager, skipping: %v", comp.ID, err)
		}
	}

	return supportedComponents
}

// getPipelineID returns the pipeline id for the given component.
func getPipelineID(comp *component.Component) (pipeline.ID, error) {
	signal, err := getSignalForComponent(comp)
	if err != nil {
		return pipeline.ID{}, err
	}
	pipelineName := fmt.Sprintf("%s%s", OtelNamePrefix, EncodeNameSegment(comp.ID))
	return pipeline.NewIDWithName(signal, pipelineName), nil
}

// GetControlProtocolReceiverID returns the ID of the single receiver of a component
// whose units are delivered over the control protocol.
func GetControlProtocolReceiverID(comp *component.Component) (otelcomponent.ID, error) {
	receiverType, err := getReceiverTypeForComponent(comp)
	if err != nil {
		return otelcomponent.ID{}, err
	}
	return GetReceiverID(receiverType, EncodeNameSegment(comp.ID)+"/"+SingleReceiverStreamID), nil
}

// GetReceiverID returns the receiver id for the given unit and exporter type.
func GetReceiverID(receiverType otelcomponent.Type, unitID string) otelcomponent.ID {
	receiverName := fmt.Sprintf("%s%s", OtelNamePrefix, unitID)
	return otelcomponent.NewIDWithName(receiverType, receiverName)
}

// receiverStreamSuffix returns the receiver name segment that follows the component ID. Stream IDs are only
// unique within an input, and different inputs of the same type share a component, so the input ID
// (the unit ID without the component ID prefix) is included to keep receivers of different inputs distinct.
// It is a single segment so that the stream remains the last "/"-delimited part of the receiver name.
// Both receiver naming and status lookup must use this function to stay in sync.
func receiverStreamSuffix(compID, unitID, streamID string) string {
	inputID := strings.TrimPrefix(unitID, compID+"-")
	return EncodeNameSegment(inputID) + "-" + EncodeNameSegment(streamID)
}

// EncodeNameSegment percent-encodes "%", ":" and the characters of s that are not valid in OTel component names.
func EncodeNameSegment(s string) string {
	if !strings.ContainsFunc(s, needsEncoding) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if needsEncoding(r) {
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, "%%%02X", c)
			}
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func needsEncoding(r rune) bool {
	return r == '%' || r == ':' || unicode.In(r, unicode.Z, unicode.C, unicode.S)
}

// DecodeNameSegment reverses EncodeNameSegment.
func DecodeNameSegment(s string) (string, error) {
	return url.PathUnescape(s)
}

// GetExporterID returns the exporter id for the given exporter type and output name.
func GetExporterID(exporterType otelcomponent.Type, outputName string) otelcomponent.ID {
	exporterName := fmt.Sprintf("%s%s", OtelNamePrefix, EncodeNameSegment(outputName))
	return otelcomponent.NewIDWithName(exporterType, exporterName)
}

// BeatProcessor returns the ID and config of the beat processor that runs the given
// default processors.
//
// The beat processor shares state, such as add_cloud_metadata lookups and
// add_kubernetes_metadata watchers, only between pipelines that reference the same
// processor ID. The ID is therefore derived from the processor's final config:
// pipelines share one processor exactly when their configs are identical, however
// that config was produced. Callers must use the returned config unmodified.
func BeatProcessor(processors []map[string]any) (otelcomponent.ID, map[string]any, error) {
	cfg := map[string]any{"processors": processors}
	// encoding/json sorts map keys, so equal configs always produce equal bytes.
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return otelcomponent.ID{}, nil, fmt.Errorf("could not encode beat processor config: %w", err)
	}
	sum := sha256.Sum256(encoded)
	processorName := OtelNamePrefix + "defaults-" + hex.EncodeToString(sum[:8])
	return otelcomponent.NewIDWithName(otelcomponent.MustNewType("beat"), processorName), cfg, nil
}

// getCollectorConfigForComponent returns the Otel collector config required to run the given component.
// This function returns a full, valid configuration that can then be merged with configurations for other components.
// Note: Lists are not merged and should be handled by the caller of the method
func getCollectorConfigForComponent(
	comp *component.Component,
	logger *logp.Logger,
) (*confmap.Conf, error) {
	exporterType, err := OutputTypeToExporterType(comp.OutputType)
	if err != nil {
		return nil, err
	}
	exporterID := GetExporterID(exporterType, comp.OutputName)
	exporterConfig, outputQueueConfig, extensionConfig, processorConfig, err := getExporterConfigForComponent(comp, exporterType, logger)
	if err != nil {
		return nil, err
	}

	// Compute the effective default processor flags: start from the global feature flags,
	// then restrict further with any per-output default_processors config. This must be
	// done before building receivers so that per-input strip logic uses the same set.
	effectiveFlags, err := effectiveDefaultProcessorFlags(comp)
	if err != nil {
		return nil, fmt.Errorf("could not read per-output default_processors: %w", err)
	}
	effectiveDefaultProcessors := filterDefaultProcessors(GetDefaultProcessors(comp.BeatName()), effectiveFlags)

	receiversConfig, err := getReceiversConfigForComponent(comp, outputQueueConfig, effectiveDefaultProcessors)
	if err != nil {
		return nil, err
	}
	pipelineID, err := getPipelineID(comp)
	if err != nil {
		return nil, err
	}

	receiverKeys := slices.Sorted(maps.Keys(receiversConfig))
	pipelineConfig := map[string][]string{
		"exporters": {exporterID.String()},
		"receivers": receiverKeys,
	}

	// Build the pipeline processors list: the default beat processor first (if enabled
	// and this component's beat has any default processors), then per-output
	// processors from config, then any other processors from processorConfig (e.g. Kafka transform).
	// The beat processor is named after its config, so all pipelines with the same
	// default processors share one instance and its metadata lookups.
	var pipelineProcessors []string
	var beatProcessorID string
	var beatProcessorConfig map[string]any
	if len(effectiveDefaultProcessors) > 0 {
		id, cfg, err := BeatProcessor(effectiveDefaultProcessors)
		if err != nil {
			return nil, err
		}
		beatProcessorID, beatProcessorConfig = id.String(), cfg
		pipelineProcessors = append(pipelineProcessors, beatProcessorID)
	}

	// per output processor if any
	processors, err := extractOtelProcessors(comp)
	if err != nil {
		return nil, fmt.Errorf("could not read per output processor: %w", err)
	}

	pipelineProcessors = append(pipelineProcessors, processors...)

	if len(processorConfig) != 0 {
		// Note: processorConfig should be applied in a deterministic order.
		// Since only a single processor is ever returned from the exporter config, we ignore the ordering

		if len(processorConfig) > 1 { // Ideally this never happens but it guards any future changes
			return nil, fmt.Errorf("found more than one processor config")
		}

		pipelineProcessors = slices.AppendSeq(pipelineProcessors, maps.Keys(processorConfig))
	}

	if len(pipelineProcessors) > 0 {
		pipelineConfig["processors"] = pipelineProcessors
	}

	pipelinesConfig := map[string]any{
		pipelineID.String(): pipelineConfig,
	}

	// we need to convert []string to []interface for this to work. The keys are sorted so the list is
	// deterministic, and GetOtelConfig can recognize it as already being in its final order.
	extensionKey := make([]any, 0, len(extensionConfig))
	for _, k := range slices.Sorted(maps.Keys(extensionConfig)) {
		extensionKey = append(extensionKey, k)
	}

	fullConfig := map[string]any{
		"receivers": receiversConfig,
		"exporters": map[string]any{
			exporterID.String(): exporterConfig,
		},
		"service": map[string]any{
			"pipelines": pipelinesConfig,
		},
	}

	if extensionConfig != nil {
		fullConfig["extensions"] = extensionConfig
		fullConfig["service"] = map[string]any{
			"extensions": extensionKey,
			"pipelines":  pipelinesConfig,
		}
	}

	allProcessorsConfig := map[string]any{}
	maps.Copy(allProcessorsConfig, processorConfig)
	if beatProcessorConfig != nil {
		allProcessorsConfig[beatProcessorID] = beatProcessorConfig
	}
	if len(allProcessorsConfig) > 0 {
		fullConfig["processors"] = allProcessorsConfig
	}

	return confmap.NewFromStringMap(fullConfig), nil
}

// getReceiversConfigForComponent returns the receivers configuration for a component.
// By default each input stream produces its own receiver. When the component's InputSpec has
// SingleReceiver set, all streams are merged into one receiver keyed by the component ID with
// the placeholder SingleReceiverStreamID as the stream suffix.
// effectiveDefaultProcessors is the filtered list of default processors for this component's
// pipeline; it is used to strip duplicate per-input processor entries.
func getReceiversConfigForComponent(
	comp *component.Component,
	outputQueueConfig map[string]any,
	effectiveDefaultProcessors []map[string]any,
) (map[string]any, error) {
	receiverType, err := getReceiverTypeForComponent(comp)
	if err != nil {
		return nil, err
	}
	// this is necessary to convert policy config format to beat config format
	defaultDataStreamType, err := getDefaultDatastreamTypeForComponent(comp)
	if err != nil {
		return nil, err
	}

	// get inputs for all the units
	var inputs []receiverInput
	for _, unit := range comp.Units {
		if comp.UsesControlProtocolUnits() {
			// the receiver gets its inputs over the control protocol
			break
		}
		if unit.Type == client.UnitTypeInput && unit.Config != nil {
			unitInputs, err := getInputsForUnit(unit, defaultDataStreamType, comp, effectiveDefaultProcessors)
			if err != nil {
				return nil, err
			}
			inputs = append(inputs, unitInputs...)
		}
	}

	// A component whose policy has all streams disabled produces zero inputs. An empty
	// receivers list would cause the OTel collector to reject the pipeline and crash, so
	// fall back to a no-op receiver: the component stays OTel-managed and healthy, just
	// collecting no data. The receiver is named after the component so it is unique, and
	// getComponentState reports the status of every input unit itself.
	// A component with control protocol units has no inputs here, but its receiver
	// gets them over the control protocol, so it doesn't need the fallback.
	if len(inputs) == 0 && !comp.UsesControlProtocolUnits() {
		receiverID := GetReceiverID(otelcomponent.MustNewType(NoEnabledStreamsReceiverType), EncodeNameSegment(comp.ID))
		return map[string]any{receiverID.String(): map[string]any{}}, nil
	}

	// Beat config inside a beat receiver is nested under an additional key. Not sure if this simple translation is
	// always safe. We should either ensure this is always the case, or have an explicit mapping.
	beatName := strings.TrimSuffix(receiverType.String(), "receiver")
	binaryName := comp.BeatName()
	dataset := fmt.Sprintf("elastic_agent.%s", strings.ReplaceAll(strings.ReplaceAll(binaryName, "-", "_"), "/", "_"))

	// Build the shared receiver config (same for all receivers in this component)
	beatPaths := map[string]any{
		"home": paths.Components(),
		"data": BeatDataPath(comp.ID),
	}
	if paths.IsVersionHome() {
		// like for beats processes, files the receivers write directly, e.g. request traces, are kept with the logs of this build
		beatPaths["logs"] = paths.BuildComponentsLogs()
	}
	sharedConfig := map[string]any{
		// just like we do for beats processes, each receiver needs its own data path
		"path": beatPaths,
		// adds additional context on logs emitted by beatreceivers to uniquely identify per component logs
		"logging": map[string]any{
			"with_fields": map[string]any{
				"component": map[string]any{
					"id":      comp.ID,
					"binary":  binaryName,
					"dataset": dataset,
					"type":    comp.InputType,
				},
				"log": map[string]any{
					"source": comp.ID,
				},
			},
		},
	}
	// add the output queue config if present
	if outputQueueConfig != nil {
		sharedConfig["queue"] = outputQueueConfig
	}

	// Disable the HTTP monitoring endpoint for beat receivers running inside the
	// OTel collector. Their metrics are collected via the elasticmonitoring receiver
	// through OTel internal telemetry, so no scraping is needed.
	sharedConfig["http"] = map[string]any{
		"enabled": false,
	}

	if comp.OutputType == "kafka" || comp.OutputType == "logstash" {
		sharedConfig["include_metadata"] = true
	}
	if beatName == "heartbeat" && comp.OutputType == "elasticsearch" {
		sharedConfig["monitor_state"] = map[string]any{
			"elasticsearch": getBeatsAuthExtensionID(comp.OutputName).String(),
		}
	}
	if beatName == "filebeat" && fbfeatures.IsElasticsearchStateStoreEnabled() {
		sharedConfig["storage"] = elasticsearchStateStoreExtensionName
	}

	// indicate that beat receivers are managed by the elastic-agent
	sharedConfig["management.otel.enabled"] = true

	if receiverFeatures := beatReceiverFeatures(comp); len(receiverFeatures) > 0 {
		sharedConfig["features"] = receiverFeatures
	}

	// OTel Beat receivers never see CLI flags, so pass ELASTIC_AGENT_HOSTNAME via the
	// native Beat hostname config key for the receiver's own identity initialisation.
	if override := hostinfo.Override(); override != "" {
		sharedConfig["hostname"] = override
	}

	// When SingleReceiver is set, merge all stream inputs into one receiver instead of
	// creating one receiver per stream. Some components have shared state that cannot
	// easily be split across receivers. The receiver still gets a placeholder stream ID
	// suffix so that all receiver names uniformly contain a stream segment.
	if comp.InputSpec != nil && comp.InputSpec.Spec.SingleReceiver {
		allInputConfigs := make([]map[string]any, 0, len(inputs))
		for _, ri := range inputs {
			allInputConfigs = append(allInputConfigs, ri.config)
		}
		receiverID := GetReceiverID(receiverType, EncodeNameSegment(comp.ID)+"/"+SingleReceiverStreamID)
		receiverConfig := maps.Clone(sharedConfig)
		receiverConfig[beatName] = map[string]any{
			beatInputsKey(beatName): allInputConfigs,
		}
		return map[string]any{receiverID.String(): receiverConfig}, nil
	}

	// Create one receiver per input stream.
	receiversConfig := make(map[string]any, len(inputs))
	for _, ri := range inputs {
		if ri.streamID == "" {
			return nil, fmt.Errorf("input missing stream ID in component %s", comp.ID)
		}
		receiverID := GetReceiverID(receiverType, EncodeNameSegment(comp.ID)+"/"+receiverStreamSuffix(comp.ID, ri.unitID, ri.streamID))

		// Create a new config map for this receiver, copying shared config entries.
		// This is a shallow copy — nested map values (path, logging, http) are shared
		// across receivers. This is safe because nothing mutates them after construction.
		receiverConfig := maps.Clone(sharedConfig)
		receiverConfig[beatName] = map[string]any{
			beatInputsKey(beatName): []map[string]any{ri.config},
		}
		receiversConfig[receiverID.String()] = receiverConfig
	}

	return receiversConfig, nil
}

// ReceiverNamesForUnit returns the OTel IDs of the beat receivers that run the
// streams of an input unit, as named by getReceiversConfigForComponent. With
// single_receiver, that is the one receiver shared by all units.
func ReceiverNamesForUnit(comp *component.Component, unit component.Unit) ([]string, error) {
	receiverType, err := getReceiverTypeForComponent(comp)
	if err != nil {
		return nil, err
	}
	receiverName := func(suffix string) string {
		return GetReceiverID(receiverType, EncodeNameSegment(comp.ID)+"/"+suffix).String()
	}
	if comp.InputSpec != nil && comp.InputSpec.Spec.SingleReceiver {
		return []string{receiverName(SingleReceiverStreamID)}, nil
	}

	streams := unit.Config.GetStreams()
	names := make([]string, 0, max(len(streams), 1))
	for i, stream := range streams {
		streamID := resolveStreamID(stream.GetId(), stream.GetSource().AsMap(), unit.ID, i)
		names = append(names, receiverName(receiverStreamSuffix(comp.ID, unit.ID, streamID)))
	}
	if len(streams) == 0 {
		if beatInputID := comp.GetBeatInputIDForUnit(unit.ID); beatInputID != "" {
			names = append(names, receiverName(receiverStreamSuffix(comp.ID, unit.ID, beatInputID)))
		}
	}
	return names, nil
}

// beatReceiverFeatures unwraps agent.features from the component's feature
// source into the top-level features block expected by Beats.
func beatReceiverFeatures(comp *component.Component) map[string]any {
	if comp.Features == nil || comp.Features.Source == nil {
		return nil
	}

	agentConfig, ok := comp.Features.Source.AsMap()["agent"].(map[string]any)
	if !ok {
		return nil
	}
	receiverFeatures, _ := agentConfig["features"].(map[string]any)
	return receiverFeatures
}

// beatInputsKey returns the config key used to pass inputs/modules/monitors/protocols
// to each beat type inside its receiver config. Each beat nests its stream configuration
// under a beat-specific key (e.g. filebeat.inputs, metricbeat.modules, heartbeat.monitors).
func beatInputsKey(beatName string) string {
	switch beatName {
	case "metricbeat", "auditbeat":
		return "modules"
	case "heartbeat":
		return "monitors"
	case "packetbeat":
		return "protocols"
	default:
		// filebeat, osquerybeat, and any future beats use "inputs"
		return "inputs"
	}
}

// GetDefaultProcessors returns the default processors for the given beat.
// These mirror the fleetDefaultProcessors that each beat sets for process mode.
// Heartbeat sets fleetDefaultProcessors=nil, so it gets no default processors.
func GetDefaultProcessors(beatName string) []map[string]any {
	switch beatName {
	case "heartbeat":
		return nil
	case "metricbeat": // From https://github.com/elastic/beats/blob/1d17cc1b860da252d3cf6f29033609f1ec86dfdc/x-pack/metricbeat/cmd/root.go#L60
		return []map[string]any{
			{"add_host_metadata": nil},
			{"add_cloud_metadata": nil},
			{"add_docker_metadata": nil},
			{"add_kubernetes_metadata": nil},
		}
	case "auditbeat": // From https://github.com/elastic/beats/blob/1d17cc1b860da252d3cf6f29033609f1ec86dfdc/x-pack/auditbeat/cmd/root.go#L76
		return []map[string]any{
			{"add_host_metadata": nil},
			{"add_cloud_metadata": nil},
			{"add_docker_metadata": nil},
		}
	case "osquerybeat": // From https://github.com/elastic/beats/blob/1d17cc1b860da252d3cf6f29033609f1ec86dfdc/x-pack/osquerybeat/cmd/root.go#L211
		return []map[string]any{
			{"add_host_metadata": nil},
			{"add_cloud_metadata": nil},
		}
	case "packetbeat": // From https://github.com/elastic/beats/blob/1d17cc1b860da252d3cf6f29033609f1ec86dfdc/x-pack/packetbeat/cmd/root.go#L74
		// Equivalent to the if/then/else in process mode but expressed using
		// when conditions so the beatprocessor can handle each step independently.
		return []map[string]any{
			{
				"drop_fields": map[string]any{
					"when.contains.tags": "forwarded",
					"fields":             []string{"host"},
				},
			},
			{
				"add_host_metadata": map[string]any{
					"when.not.contains.tags": "forwarded",
				},
			},
			{"add_cloud_metadata": nil},
			{"add_docker_metadata": nil},
			{
				"detect_mime_type": map[string]any{
					"field":  "http.request.body.content",
					"target": "http.request.mime_type",
				},
			},
			{
				"detect_mime_type": map[string]any{
					"field":  "http.response.body.content",
					"target": "http.response.mime_type",
				},
			},
		}
	default: // filebeat and all other beats including internal monitoring ("") from https://github.com/elastic/beats/blob/1d17cc1b860da252d3cf6f29033609f1ec86dfdc/x-pack/filebeat/cmd/root.go#L46
		return []map[string]any{
			{
				"add_host_metadata": map[string]any{
					"when.not.contains.tags": "forwarded",
				},
			},
			{"add_cloud_metadata": nil},
			{"add_docker_metadata": nil},
			{"add_kubernetes_metadata": nil},
		}
	}
}

// getExporterConfigForComponent returns the exporter configuration and queue settings for a component. Note that a
// valid component is always created from a single output config, so there should only be one output unit per
// component; if there is more than one, this function returns the first.
func getExporterConfigForComponent(comp *component.Component, exporterType otelcomponent.Type, logger *logp.Logger) (
	exporterCfg map[string]any,
	queueCfg map[string]any,
	extensionCfg map[string]any,
	processors map[string]any, err error,
) {
	outputUnit, ok := comp.OutputUnit()
	if !ok {
		return nil, nil, nil, nil, nil
	}

	exporterCfg, queueCfg, extensionCfg, processors, err = unitToExporterConfig(
		outputUnit,
		comp.OutputName,
		exporterType,
		logger,
	)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return exporterCfg, queueCfg, extensionCfg, processors, nil
}

// getSignalForComponent returns the otel signal for the given component. Currently, this is always logs, even for
// metricbeat.
func getSignalForComponent(comp *component.Component) (pipeline.Signal, error) {
	beatName := comp.BeatName()
	switch beatName {
	case "filebeat", "metricbeat", "auditbeat", "heartbeat", "osquerybeat", "packetbeat":
		return pipeline.SignalLogs, nil
	default:
		return pipeline.Signal{}, fmt.Errorf("unknown otel signal for input type: %s", comp.InputType)
	}
}

// getReceiverTypeForComponent returns the receiver type for the given component.
func getReceiverTypeForComponent(comp *component.Component) (otelcomponent.Type, error) {
	beatName := comp.BeatName()
	switch beatName {
	case "filebeat", "metricbeat", "auditbeat", "heartbeat", "osquerybeat", "packetbeat":
		return otelcomponent.MustNewType(beatName + "receiver"), nil
	default:
		return otelcomponent.Type{}, fmt.Errorf("unknown otel receiver type for input type: %s", comp.InputType)
	}
}

// OutputTypeToExporterType returns the exporter type for the given output type.
func OutputTypeToExporterType(outputType string) (otelcomponent.Type, error) {
	switch outputType {
	case "elasticsearch":
		return otelcomponent.MustNewType("elasticsearch"), nil
	case "logstash":
		return otelcomponent.MustNewType("logstash"), nil
	case "kafka":
		return otelcomponent.MustNewType("kafka"), nil
	default:
		return otelcomponent.Type{}, fmt.Errorf("unknown otel exporter type for output type: %s", outputType)
	}
}

// unitToExporterConfig translates an output unit into OTel component configuration(s).
// The returned configurations include:
// - exportersCfg: OTel exporter configuration
// - queueSettings: the output's queue configuration
// - extensionCfg: OTel extension configuration, or nil if not needed for the exporter
// - processorCfg: OTel processor configuration or nil if not needed for the exporter
// - err: the error, if any
func unitToExporterConfig(unit component.Unit, outputName string, exporterType otelcomponent.Type, logger *logp.Logger) (
	exportersCfg map[string]any,
	queueSettings map[string]any,
	extensionCfg map[string]any,
	processorCfg map[string]any, err error,
) {
	if unit.Type == client.UnitTypeInput {
		return nil, nil, nil, nil, fmt.Errorf("unit type is an input, expected output: %v", unit)
	}

	// translate the configuration
	unitConfigMap := unit.Config.GetSource().AsMap() // this is what beats do in libbeat/management/generate.go
	removeRedactionMarkers(unitConfigMap)
	outputCfgC, err := config.NewConfigFrom(unitConfigMap)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("error translating config for output: %s, unit: %s, error: %w", outputName, unit.ID, err)
	}

	// if there's an otel override config, extract it, we'll apply it after the conversion
	otelOverrideCfgC, err := extractOutputOtelOverrideConfig(outputCfgC)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	// Config translation function can mutate queue settings defined under output config
	exporterConfig, processorConfig, extensionConfig, err := OutputConfigToExporterConfig(logger, exporterType, outputCfgC, outputName)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("error translating config for output: %s, unit: %s, error: %w", outputName, unit.ID, err)
	}

	// If output config contains queue settings defined by user/preset field, it should be promoted to the receiver section
	if ok := outputCfgC.HasField("queue"); ok {
		err := outputCfgC.Unpack(&queueSettings)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("error unpacking queue settings for output: %s, unit: %s, error: %w", outputName, unit.ID, err)
		}
		if queue, ok := queueSettings["queue"].(map[string]any); ok {
			queueSettings = queue
		}
	}

	// if there's an otel override section for the exporter, we should apply it
	exporterOverrideCfg, err := getOutputOtelOverrideExporterConfig(otelOverrideCfgC)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	koanfmaps.Merge(exporterOverrideCfg, exporterConfig)

	// if there's an otel override section for extensions, extract it and apply it to individual extension configs
	extensionsOverrideCfg, err := getOutputOtelOverrideExtensionsConfig(otelOverrideCfgC)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	if exporterType.String() == "elasticsearch" {
		if extensionOverrideCfg, found := extensionsOverrideCfg[BeatsAuthExtensionType]; found {
			extensionID := getBeatsAuthExtensionID(outputName).String()
			if extensionConfig == nil {
				extensionConfig = map[string]any{}
			}
			beatsAuthCfg, ok := extensionConfig[extensionID].(map[string]any)
			if !ok {
				beatsAuthCfg = map[string]any{}
				extensionConfig[extensionID] = beatsAuthCfg
			}
			koanfmaps.Merge(extensionOverrideCfg, beatsAuthCfg)
		}

		if fbfeatures.IsElasticsearchStateStoreEnabled() {
			// Add the Elasticsearch state store extension for agentless mode and
			// reuse the output's Beats authenticator for endpoints and transport.
			extensionConfig[elasticsearchStateStoreExtensionName] = map[string]any{
				"auth": map[string]any{
					"authenticator": getBeatsAuthExtensionID(outputName).String(),
				},
			}
		}
	}

	return exporterConfig, queueSettings, extensionConfig, processorConfig, nil
}

// removeRedactionMarkers deletes the keys the coordinator adds next to secrets for diagnostics
// redaction. Collector components reject unknown keys, so these must not reach their configs.
// Beat receiver inputs keep them: the Beats ignore them and diagnostics need them to redact.
func removeRedactionMarkers(v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if strings.HasPrefix(k, diagnostics.RedactionMarkerPrefix) {
				delete(t, k)
				continue
			}
			removeRedactionMarkers(child)
		}
	case []any:
		for _, child := range t {
			removeRedactionMarkers(child)
		}
	}
}

// getInputsForUnit returns the beat inputs for a unit. These can directly be plugged into a beats receiver config.
// It mainly calls a conversion function from the control protocol client.
// receiverInput pairs a beat input config with its authoritative stream ID.
// The stream ID comes from the proto Stream.Id field and is used as the receiver
// name suffix. It is kept separate from the input map because not all input types
// (e.g. metricbeat modules) carry "id" in their source config.
type receiverInput struct {
	unitID   string
	streamID string
	config   map[string]any
}

// resolveStreamID returns the canonical stream ID for a given proto stream, unit ID,
// and stream index. It follows the same fallback chain used when naming per-stream
// receivers: proto Stream.Id → stream source "id" field → generated ID from unit ID
// and index. Both the receiver naming (otelconfig.go) and status lookup (status.go)
// must use this function to stay in sync.
func resolveStreamID(streamID string, streamSource map[string]any, unitID string, index int) string {
	if streamID != "" {
		return streamID
	}
	if id, ok := streamSource["id"].(string); ok && id != "" {
		return id
	}
	return fmt.Sprintf("%s-%d", unitID, index)
}

func getInputsForUnit(unit component.Unit, defaultDataStreamType string, comp *component.Component, effectiveDefaultProcessors []map[string]any) ([]receiverInput, error) {
	agentInfo := client.AgentInfoFromProto(comp.AgentInfo)
	inputs, err := management.CreateInputsFromStreamsForReceiver(unit.Config, defaultDataStreamType, agentInfo)
	if err != nil {
		return nil, err
	}

	// Build the stream ID list from the proto. CreateInputsFromStreamsForReceiver
	// returns one input per stream in order, so we can zip them together.
	streams := unit.Config.GetStreams()

	// Handle input types that are namespaced to their component type by either a prefix or suffix.
	// CreateInputsFromStreams doesn't do this, each beat does it on its own in a transform
	// function. For filebeat, see: https://github.com/elastic/beats/blob/main/x-pack/filebeat/cmd/agent.go
	inputTypePrefix, inputTypeSuffix, inputTypeHasSlash := strings.Cut(comp.InputType, "/")
	result := make([]receiverInput, len(inputs))
	for i, input := range inputs {
		switch {
		case inputTypeHasSlash && inputTypeSuffix == "metrics":
			// metricbeat: "system/metrics" → "module: system" per https://www.elastic.co/docs/reference/beats/metricbeat/configuration-metricbeat
			input["module"] = inputTypePrefix
		case inputTypeHasSlash && inputTypePrefix == "audit":
			// auditbeat: "audit/auditd" → "module: auditd" per https://www.elastic.co/docs/reference/beats/auditbeat/configuration-auditbeat
			if _, ok := input["module"]; !ok {
				input["module"] = inputTypeSuffix
			}
		case inputTypeHasSlash && inputTypePrefix == "synthetics":
			// heartbeat: "synthetics/http" → "type: http" per https://www.elastic.co/docs/reference/beats/heartbeat/configuration-heartbeat-options
			if _, ok := input["type"]; !ok {
				input["type"] = inputTypeSuffix
			}
		default:
			if _, ok := input["type"]; !ok {
				input["type"] = comp.InputType
			}
		}

		// Strip per-input copies of default processors already run by the beatprocessor.
		// Only strip processors that are actually in the effective set for this pipeline;
		// if a processor was disabled globally or per-output it won't be stripped.
		if len(effectiveDefaultProcessors) > 0 {
			if _, ok := input["processors"]; ok {
				input["processors"] = stripDefaultProcessors(effectiveDefaultProcessors, input["processors"])
			}
		}

		var protoStreamID string
		if i < len(streams) {
			protoStreamID = streams[i].GetId()
		}
		streamID := resolveStreamID(protoStreamID, input, unit.ID, i)
		result[i] = receiverInput{unitID: unit.ID, streamID: streamID, config: input}
	}

	// A Synthetics browser monitor compiles into a single synthetics/browser input
	// with three streams: the "browser" monitor stream, which carries the schedule,
	// plus schedule-less "browser.network" and "browser.screenshot" auxiliary streams
	// used only for data-stream routing. Classic (process) heartbeat collapses these
	// into a single monitor via stdfields.UnnestStream, keeping only the base stream
	// and dropping the auxiliary ones. The beat-receiver path emits one monitor per
	// stream instead, so the schedule-less streams have to be filtered out here — the
	// heartbeatreceiver otherwise rejects them ("missing required field accessing
	// 'heartbeat.monitors.0.schedule'") and the whole component fails to start.
	// See https://github.com/elastic/elastic-agent/issues/15968.
	if comp.InputType == "synthetics/browser" {
		result = keepScheduledMonitors(result)
	}

	if comp.BeatName() == "heartbeat" {
		result = useInputIDForMonitorsWithoutOrigin(result, unit.Config)
	}

	if comp.InputSpec != nil && comp.InputSpec.Spec.SingleReceiver && comp.InputType == "osquery" {
		result = injectOsqueryConfig(result, unit)
	}

	return result, nil
}

// keepScheduledMonitors filters beat-receiver inputs down to those that represent an
// actual heartbeat monitor, i.e. streams that define a schedule. Auxiliary Synthetics
// browser sub-streams (browser.network, browser.screenshot) carry no schedule and exist
// only for data-stream routing, mirroring what stdfields.UnnestStream drops in classic
// heartbeat. If no stream defines a schedule the config is malformed, so the inputs are
// returned unchanged to let the heartbeatreceiver surface the real validation error
// rather than silently producing a monitor-less component.
func keepScheduledMonitors(inputs []receiverInput) []receiverInput {
	scheduled := make([]receiverInput, 0, len(inputs))
	for _, ri := range inputs {
		if sched, ok := ri.config["schedule"]; ok && sched != nil && sched != "" {
			scheduled = append(scheduled, ri)
		}
	}
	if len(scheduled) == 0 {
		return inputs
	}
	return scheduled
}

// useInputIDForMonitorsWithoutOrigin sets the input id as the monitor id for
// monitors without an "origin" (created from the Fleet integration), as classic
// heartbeat does in stdfields.UnnestStream.
func useInputIDForMonitorsWithoutOrigin(inputs []receiverInput, cfg *proto.UnitExpectedConfig) []receiverInput {
	inputID := cfg.GetId()
	if inputID == "" || len(inputs) != 1 {
		return inputs
	}
	if origin, _ := inputs[0].config["origin"].(string); origin != "" {
		return inputs
	}
	inputs[0].config["id"] = inputID
	return inputs
}

// stripDefaultProcessors removes per-input processor entries that exactly match
// (same name and config) a processor in the effective defaults handled by the
// beatprocessor, so they don't run twice. Entries with a matching name but
// different config are kept so user customisations are not silently discarded.
// defaults is the already-filtered list of processors the beatprocessor will run.
func stripDefaultProcessors(defaults []map[string]any, raw any) []any {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	if len(defaults) == 0 {
		return list
	}
	defaultsByName := make(map[string]any, len(defaults))
	for _, p := range defaults {
		maps.Copy(defaultsByName, p)
	}
	filtered := make([]any, 0, len(list))
	for _, item := range list {
		p, ok := item.(map[string]any)
		if !ok || len(p) != 1 {
			filtered = append(filtered, item)
			continue
		}
		var key string
		for k := range p {
			key = k
		}
		if defaultVal, isDefault := defaultsByName[key]; isDefault && reflect.DeepEqual(p[key], defaultVal) {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered
}

// EffectiveDefaultMonitoringProcessors returns the generic (beat-agnostic) default processor
// list filtered by the effective default_processors flags — global feature flags AND
// any per-output restriction configured on comp's output unit. If comp is nil, only
// the global flags are applied.
//
// The list is deliberately independent of comp's beat: it is used for the monitoring
// pipelines that may source data from many beats but can only have one set of global processors.
func EffectiveDefaultMonitoringProcessors(comp *component.Component) ([]map[string]any, error) {
	flags := features.GetDefaultProcessors()
	if comp != nil {
		var err error
		flags, err = effectiveDefaultProcessorFlags(comp)
		if err != nil {
			return nil, err
		}
	}
	return filterDefaultProcessors(GetDefaultProcessors(""), flags), nil
}

// effectiveDefaultProcessorFlags returns the DefaultProcessorFlags to use for the
// given component. It merges the global feature flags with an optional per-output
// default_processors block from the output unit config. Per-output settings can
// only further restrict the global flags, not re-enable globally disabled processors.
func effectiveDefaultProcessorFlags(comp *component.Component) (features.DefaultProcessors, error) {
	global := features.GetDefaultProcessors()

	outputUnit, ok := comp.OutputUnit()
	if !ok {
		return global, nil
	}

	// Fast-path: avoid the expensive AsMap() allocation when default_processors
	// is absent from the output config (the common case).
	if _, ok := outputUnit.Config.GetSource().GetFields()["default_processors"]; !ok {
		return global, nil
	}

	unitConfigMap := outputUnit.Config.GetSource().AsMap()
	outputCfg, err := config.NewConfigFrom(unitConfigMap)
	if err != nil {
		return features.DefaultProcessors{}, fmt.Errorf("error translating config for output %s: %w", comp.OutputName, err)
	}

	dpChild, err := outputCfg.Child("default_processors", -1)
	if err != nil {
		return features.DefaultProcessors{}, fmt.Errorf("error reading default_processors for output %s: %w", comp.OutputName, err)
	}

	var dpCfg features.DefaultProcessors
	if err := dpChild.Unpack(&dpCfg); err != nil {
		return features.DefaultProcessors{}, fmt.Errorf("error parsing default_processors for output %s: %w", comp.OutputName, err)
	}

	return global.Restrict(dpCfg), nil
}

// filterDefaultProcessors returns the subset of processors that are enabled by flags.
// Individual add_x_metadata processors are filtered via flags.IsEnabled; processors
// with a name not tracked by a dedicated flag are always kept.
func filterDefaultProcessors(processors []map[string]any, flags features.DefaultProcessors) []map[string]any {
	result := make([]map[string]any, 0, len(processors))
	for _, p := range processors {
		if len(p) != 1 {
			result = append(result, p)
			continue
		}
		var name string
		for k := range p {
			name = k
		}
		if flags.IsEnabled(name) {
			result = append(result, p)
		}
	}
	return result
}

// injectOsqueryConfig replicates what osquerybeatCfgFromStreams does in process
// mode: it attaches the input-level "osquery" field (schedule, packs, decorators,
// etc.) to the osquery_manager.result stream and moves that stream to position 0
// so that inputs[0].Osquery is non-nil when config_plugin.Set() reads it at
// beat startup.
func injectOsqueryConfig(result []receiverInput, unit component.Unit) []receiverInput {
	// Mirror the implementation from https://github.com/elastic/beats/blob/7764586737b76758db262a06fb3c594c52185c48/x-pack/osquerybeat/cmd/root.go#L92
	//
	// The osquery object may be nil when the integration has no scheduled queries (live-query-only policy).
	// In that case we still need to reorder streams so that osquery_manager.result is at
	// inputs[0] — osquerybeat wires its client to inputs[0] and live-query result rows must
	// land in the result stream, not action.responses.
	osqMap, _ := unit.Config.GetSource().AsMap()["osquery"].(map[string]any)
	for i, ri := range result {
		// "osquery_manager.result" is the dataset of the stream that carries osquery
		// scheduled query results and must receive the input-level osquery configuration.
		datastream, ok := ri.config["data_stream"].(map[string]any)
		if !ok {
			continue
		}
		dataset, _ := datastream["dataset"].(string)
		if dataset != "osquery_manager.result" {
			continue
		}
		if osqMap != nil {
			if _, exists := result[i].config["osquery"]; !exists {
				// Clone before mutating so we don't modify the map returned by CreateInputsFromStreamsForReceiver.
				result[i].config = maps.Clone(result[i].config)
				result[i].config["osquery"] = osqMap
			}
		}
		// Move the result stream to position 0, shifting preceding streams right by one.
		// This mirrors osquerybeatCfgFromStreams which prepends the result stream so that
		// all other streams follow in their original relative order. A simple swap would
		// displace whichever stream was at index 0 to index i, corrupting that order.
		resultStream := result[i]
		copy(result[1:i+1], result[0:i])
		result[0] = resultStream
		break
	}

	// Mirror osquerybeatCfgFromStreams: propagate unit-level namespace to each stream's
	// data_stream.namespace when not already set.
	ns := unit.Config.GetDataStream().GetNamespace()
	if ns == "" {
		ns = "default"
	}
	for i, ri := range result {
		ds, ok := ri.config["data_stream"].(map[string]any)
		if !ok {
			continue
		}
		if _, hasNS := ds["namespace"]; hasNS {
			continue
		}
		cloned := maps.Clone(ri.config)
		clonedDS := maps.Clone(ds)
		clonedDS["namespace"] = ns
		cloned["data_stream"] = clonedDS
		result[i].config = cloned
	}

	return result
}

// extractOtelProcessors extracts the processor IDs from the output configuration.
func extractOtelProcessors(comp *component.Component) ([]string, error) {
	outputUnit, ok := comp.OutputUnit()
	if !ok {
		return nil, nil
	}
	unitConfigMap := outputUnit.Config.GetSource().AsMap() // this is what beats do in libbeat/management/generate.go
	outputConfig, err := config.NewConfigFrom(unitConfigMap)
	if err != nil {
		return nil, fmt.Errorf("error translating config for output: %s, unit: %s, error: %w", comp.OutputName, outputUnit.ID, err)
	}

	if !outputConfig.HasField("processors") {
		return nil, nil
	}

	processorIdsC, err := outputConfig.Child("processors", -1)
	if err != nil {
		return nil, err
	}

	var processorIds []string
	if err := processorIdsC.Unpack(&processorIds); err != nil {
		return nil, err
	}
	return processorIds, nil
}

// OutputConfigToExporterConfig translates the output configuration to an exporter configuration.
// It can also return a processor configuration (if any)
func OutputConfigToExporterConfig(logger *logp.Logger,
	exporterType otelcomponent.Type,
	outputConfig *config.C,
	outputName string,
) (map[string]any, map[string]any, map[string]any, error) {
	configTranslationFunc, ok := configTranslationFuncForExporter[exporterType]
	if !ok {
		return nil, nil, nil, fmt.Errorf("no config translation function for exporter type: %s", exporterType)
	}

	exporterConfig, processorConfig, extensionConfig, err := configTranslationFunc(outputConfig, outputName, logger)
	if err != nil {
		return nil, nil, nil, err
	}

	return exporterConfig, processorConfig, extensionConfig, nil
}

// getDefaultDatastreamTypeForComponent returns the default datastream type for a given component.
// This is needed to translate from the agent policy config format to the beats config format.
func getDefaultDatastreamTypeForComponent(comp *component.Component) (string, error) {
	beatName := comp.BeatName()
	switch beatName {
	case "filebeat", "auditbeat", "heartbeat", "osquerybeat", "packetbeat":
		return "logs", nil
	case "metricbeat":
		return "metrics", nil
	default:
		return "", fmt.Errorf("input type not supported by Otel: %s", comp.InputType)
	}
}

// extractOutputOtelOverrideConfig removes the configuration under the otel override key from the provided configuration
// and returns it.
func extractOutputOtelOverrideConfig(cfg *config.C) (*config.C, error) {
	if !cfg.HasField(outputOtelOverrideFieldName) {
		return nil, nil
	}
	otelCfg, err := cfg.Child(outputOtelOverrideFieldName, -1)
	if err != nil {
		return nil, err
	}
	_, err = cfg.Remove(outputOtelOverrideFieldName, -1)
	if err != nil {
		return nil, err
	}
	return otelCfg, nil
}

// getOutputOtelOverrideExporterConfig returns the exporter override configuration from the given otel override
// configuration as a map[string]any. It does not modify the input.
func getOutputOtelOverrideExporterConfig(otelOverrideCfg *config.C) (map[string]any, error) {
	if otelOverrideCfg == nil {
		return nil, nil
	}
	if !otelOverrideCfg.HasField(outputOtelOverrideExporterFieldName) {
		return nil, nil
	}
	exporterCfgC, err := otelOverrideCfg.Child(outputOtelOverrideExporterFieldName, -1)
	if err != nil {
		return nil, err
	}
	exporterCfgMap := make(map[string]any)
	err = exporterCfgC.Unpack(&exporterCfgMap)
	if err != nil {
		return nil, err
	}
	return exporterCfgMap, nil
}

// getOutputOtelOverrideExporterConfig returns the override configuration for extensions from the given otel override
// configuration. The return value is a map keyed by extension types, with configuration overrides as values.
func getOutputOtelOverrideExtensionsConfig(otelOverrideCfg *config.C) (map[string]map[string]any, error) {
	if otelOverrideCfg == nil {
		return nil, nil
	}
	if !otelOverrideCfg.HasField(outputOtelOverrideExtensionsFieldName) {
		return nil, nil
	}
	extensionsCfgC, err := otelOverrideCfg.Child(outputOtelOverrideExtensionsFieldName, -1)
	if err != nil {
		return nil, err
	}
	extensionsCfgMap := make(map[string]map[string]any)
	err = extensionsCfgC.Unpack(&extensionsCfgMap)
	if err != nil {
		return nil, err
	}
	return extensionsCfgMap, nil
}

func BeatDataPath(componentId string) string {
	return filepath.Join(paths.Run(), componentId)
}
