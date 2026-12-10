# Collector internal telemetry monitoring

When Beats run as receivers inside the EDOT Collector, they no longer expose the Beats HTTP stats endpoint. Instead, the Agent reads the Collector's own internal telemetry and turns it ECS format so the existing Agent monitoring data streams and dashboards keep
working.

This page describes how that works. The individual components are documented in their own READMEs:

| Component | Type | Role | README |
|---|---|---|---|
| `internaltelemetry` | Telemetry factory | Adds a manual reader to the Collector's meter provider so its metrics can be read in process | — |
| `elasticmonitoringreceiver` | Metrics receiver | Polls the manual reader on an interval and emits the raw metrics | [README](../internal/edot/receivers/elasticmonitoring/README.md) |
| `elasticmonitoringprocessor` | Metrics processor | Groups, aggregates, and renames the raw metrics into one metrics group per monitoring event, using Beats field names | [README](../internal/edot/processors/elasticmonitoring/README.md) |
| `elasticmonitoringconnector` | Metrics-to-logs connector | Turns each metrics group into a Beats-format log record | [README](../internal/edot/connectors/elasticmonitoring/README.md) |
| `elastic_meter_lifecycle` | Extension | Releases a stopped component's meters during partial receiver reloads | — |

All of these are internal. Their configuration, behavior, and output can change without notice. The Agent generates
their configuration; they are not meant to be configured by hand.

## Data flow

```mermaid
flowchart LR
    subgraph collector["EDOT Collector process"]
        direction LR
        SDK["Collector meter provider<br/>(internal telemetry)"]
        MR["internaltelemetry<br/>manual reader"]
        SDK --> MR

        subgraph metrics["metrics pipeline"]
            direction LR
            R["elasticmonitoringreceiver"]
            P["elasticmonitoringprocessor"]
            F["file exporter"]
            R --> P --> F
        end

        subgraph logs["logs pipeline (Elasticsearch monitoring output only)"]
            direction LR
            BP["beat processor<br/>(default processors, optional)"]
            ES["elasticsearch exporter<br/>(monitoring output)"]
            BP --> ES
        end

        C["elasticmonitoringconnector"]
        MR -- "ReadMetrics() every interval" --> R
        P --> C
        C --> BP
    end

    F --> DIAG[("elastic-agent-metrics.ndjson<br/>in the Agent logs directory")]
    ES --> IDX[("metrics-elastic_agent.elastic_agent-*<br/>metrics-elastic_agent.filebeat_input-*")]
```

1. **Collect.** The Collector records internal metrics for every component: exporter queue and send counters
   (`otelcol_exporter_*`), Elasticsearch exporter metrics (`otelcol.elasticsearch.*`), and the Beats monitoring
   registries, which the Beats RegistryBridge exposes as OTel instruments. With the `telemetry.newPipelineTelemetry`
   feature gate on, each component's metrics carry its ID and kind as scope attributes (`otelcol.component.id` and
   `otelcol.component.kind`). The Agent always passes this gate when it starts the Collector (see
   `execution_subprocess.go`).
2. **Read.** `internaltelemetry.NewFactory` wraps the Collector's default telemetry factory and adds an
   `sdkmetric.ManualReader` to the meter provider it builds. `internaltelemetry.ReadMetrics` collects from that reader on
   demand. Telemetry factories and collector components have no supported way to reach each other, so the factory is
   kept in a package-level variable.
3. **Receive.** `elasticmonitoringreceiver` calls `ReadMetrics` once at start-up and then every `interval`, converts
   the OTel SDK `metricdata` into `pmetric.Metrics` without renaming anything, and sends the result down the metrics
   pipeline.
4. **Process.** `elasticmonitoringprocessor` builds one `ResourceMetrics` per monitoring event. Scope attributes
   identify the event type (`elastic.monitoring.event.type`) and the Agent component (`component.id`). Metric names are
   Beats field paths, for example `beat.stats.libbeat.output.events.acked`.
5. **Fan out.** The metrics pipeline always exports to a file exporter, which writes the processed metrics as OTLP JSON
   for diagnostics. When the monitoring output is Elasticsearch, the connector is a second exporter on the same
   pipeline.
6. **Convert.** `elasticmonitoringconnector` clones an event template for each metrics group, adds the component and
   input identity and the metric values, and emits one log record per event. It also copies `data_stream.*` onto the
   record attributes so the Elasticsearch exporter routes each document to the right data stream.
7. **Ship.** The logs pipeline optionally runs the default Beats processors (through the `beat` processor) and sends
   the documents to the monitoring Elasticsearch exporter.

The processor runs before the fan-out, so the diagnostics file and Elasticsearch get the same processed metrics, and
the diagnostics file stays in standard OTel metrics format.

## Event types

The processor emits three kinds of events. The connector uses the event type to pick the template, and the template
decides the data stream.

| Event type | One event per | Source metrics | Fields | Data stream |
|---|---|---|---|---|
| `exporter` | Elasticsearch exporter | `otelcol_exporter_*` and `otelcol.elasticsearch.*` with `otelcol.component.kind: exporter` | `beat.stats.libbeat.output.*`, `beat.stats.libbeat.pipeline.queue.*` | `metrics-elastic_agent.elastic_agent-<namespace>` |
| `receiver` | Agent component | RegistryBridge metrics without an `input_id` attribute | `beat.stats.libbeat.*`, `beat.stats.<beat>.*` | `metrics-elastic_agent.elastic_agent-<namespace>` |
| `input` | Agent component and input ID | Filebeat receiver metrics with an `input_id` attribute | `filebeat_input.*`, plus `filebeat_input.id` and `filebeat_input.input` | `metrics-elastic_agent.filebeat_input-<namespace>` |

Receivers that share a base component ID (for example, one receiver per stream or container) are summed into a single
`receiver` or `input` event. The processor README lists the field mappings.

## Generated configuration

`injectMonitoringReceiver` in `internal/pkg/otel/manager/manager.go` merges the following into the Collector
configuration. It runs only when the Agent has components to run in the Collector and both `agent.monitoring.enabled`
and `agent.monitoring.metrics` are on. This is a simplified example for an Agent with an Elasticsearch data output named `default` and an
Elasticsearch monitoring output:

```yaml
receivers:
  elasticmonitoringreceiver/_agent-component/internal-telemetry-monitoring:
    interval: 60s # agent.monitoring.metrics_period

processors:
  elasticmonitoringprocessor/_agent-component/internal-telemetry-monitoring:
    exporter_names:
      elasticsearch/_agent-component/default: elasticsearch-default
      elasticsearch/_agent-component/monitoring: elasticsearch-monitoring
  # Only when default processors are enabled for the monitoring output.
  beat/_agent-component/internal-telemetry-monitoring:
    processors: [...]

connectors:
  # Only when the monitoring output is Elasticsearch.
  elasticmonitoringconnector/_agent-component/internal-telemetry-monitoring:
    event_template: {...}       # monitoringEventTemplate
    input_event_template: {...} # monitoringInputEventTemplate

exporters:
  file/_agent-component/internal-telemetry-monitoring:
    path: <logs directory>/elastic-agent-metrics.ndjson
    format: json
    rotation:
      max_megabytes: 10
      max_backups: 1

service:
  pipelines:
    metrics/_agent-component/internal-telemetry-monitoring:
      receivers: [elasticmonitoringreceiver/_agent-component/internal-telemetry-monitoring]
      processors: [elasticmonitoringprocessor/_agent-component/internal-telemetry-monitoring]
      exporters:
        - file/_agent-component/internal-telemetry-monitoring
        - elasticmonitoringconnector/_agent-component/internal-telemetry-monitoring
    # Only when the monitoring output is Elasticsearch.
    logs/_agent-component/internal-telemetry-monitoring:
      receivers: [elasticmonitoringconnector/_agent-component/internal-telemetry-monitoring]
      processors: [beat/_agent-component/internal-telemetry-monitoring]
      exporters: [elasticsearch/_agent-component/monitoring]
```

The `elasticsearch/_agent-component/monitoring` exporter itself comes from the monitoring components that the Agent
already translates to the Collector. This code only reuses it.

## Diagnostics file

`elastic-agent-metrics.ndjson` sits in the Agent logs directory, so diagnostics bundles include it automatically. It
contains one OTLP JSON metrics record per collection interval, holding the processor's output. It is written even when
the monitoring output isn't Elasticsearch, which makes it the first place to look when monitoring documents are missing
in Elasticsearch.

## Meter lifecycle under partial reload

The OTel SDK caches meters by scope, and with `telemetry.newPipelineTelemetry` each component instance has its own
scope. The cache never shrinks, so without help every receiver generation created by a partial reload keeps its meters
forever.

When partial receiver reload is on, the `internaltelemetry` factory gives each component its own meter provider
(`lifecycle.go`). The `elastic_meter_lifecycle` extension, which `injectMeterLifecycleExtension` in `manager.go` adds
to every Agent-generated configuration, watches component status, and when a component reports
`StatusStopped` it calls `internaltelemetry.ComponentStopped`, which drops that component's meter provider. The manual
reader reads the per-component providers through a metric producer, so the receiver still sees every live component's
metrics. With partial reload off, a full reload rebuilds the whole meter provider and this mechanism isn't used.

## Limitations

- **Only an Elasticsearch monitoring output ships events.** The connector and logs pipeline are added only when an
  `elasticsearch/_agent-component/monitoring` exporter exists. With a Logstash or Kafka monitoring output, the metrics
  reach only the diagnostics file. See [elastic/elastic-agent#18239](https://github.com/elastic/elastic-agent/issues/18239).
- **Only Elasticsearch exporters produce `exporter` events.** The processor ignores exporters whose ID doesn't start
  with `elasticsearch/`, and the output mapping depends on `otelcol.elasticsearch.*` metrics. A Logstash or Kafka data
  output gets no `beat.stats.libbeat.output.*` event. The Beats Logstash exporter doesn't record any OTel metrics in
  the first place.
- **Only Filebeat inputs produce `input` events.**
- **Semantics differ from standalone Beats.** The output and queue fields are derived from Collector metrics to fit the
  Beats model as closely as possible, so values won't always match what a standalone Beat would report for the same
  workload.

## Code map

| Path | Contents |
|---|---|
| `internal/edot/internaltelemetry/factory.go` | Wrapped telemetry factory, manual reader, `ReadMetrics` |
| `internal/edot/internaltelemetry/lifecycle.go` | Per-component meter providers for partial reload |
| `internal/edot/internaltelemetry/monitoring.go` | Scope attribute names and event type values shared by the processor and connector |
| `internal/edot/receivers/elasticmonitoring/` | Receiver |
| `internal/edot/processors/elasticmonitoring/` | Processor and field mappings (`convert.go`) |
| `internal/edot/connectors/elasticmonitoring/` | Connector |
| `internal/edot/extensions/meterlifecycle/` | Meter lifecycle extension |
| `internal/pkg/otel/manager/manager.go` | `injectMonitoringReceiver`, event templates, exporter name lookup |
| `internal/pkg/otel/manager/execution_subprocess.go` | Feature gates passed to the Collector |
