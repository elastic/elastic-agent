### elasticmonitoringreceiver

> **NOTE**: This component is for **internal use only**. Its behavior and exposed metrics may change without notice, and backward compatibility is not guaranteed.

The `elasticmonitoringreceiver` reads the Collector's own internal telemetry and emits it as pmetric.Metric . It's the first
step of the pipeline that turns Collector telemetry into ECS format. For the full design, see
[Collector internal telemetry monitoring](../../../../docs/otel-internal-telemetry-monitoring.md).

On start-up, and then once every `interval`, the receiver calls `internaltelemetry.ReadMetrics`. `internaltelemetry` is a wrapper around collector's default telemetry factory. The elasticmonitoring receiver is thus a manual reader which converts the result from OTel SDK `metricdata` to `pmetric.Metrics` and passes it to the next consumer.

The conversion keeps everything as it is: resource attributes, scope names, versions and attributes, metric names,
descriptions, units, and gauge and sum data points. It doesn't rename, filter, or aggregate anything. That work is done
by the [`elasticmonitoringprocessor`](../../processors/elasticmonitoring/README.md).

If no reader is available, for example because the Collector started with internal metrics turned off
(`service::telemetry::metrics::level: none`), the receiver logs `couldn't collect metrics` at info level and emits
nothing for that interval.

## Required feature gate

The `telemetry.newPipelineTelemetry` feature gate must be enabled. With it, the Collector adds the
`otelcol.component.id` and `otelcol.component.kind` scope attributes to each component's metrics. The
`elasticmonitoringprocessor` uses these attributes to tell exporters and receivers apart. Without them, it can't build
exporter or input events, even though the receiver still collects and emits the metrics.

The Agent always enables this gate when it starts the Collector. If you run the Collector yourself, pass it on the
command line:

```bash
elastic-agent otel --config otel.yml --feature-gates=telemetry.newPipelineTelemetry
```

## Configuration

| Setting | Default | Description |
|---|---|---|
| `interval` | `60s` | How often to collect internal telemetry. The Agent sets it to `agent.monitoring.metrics_period`. |

## Example

The receiver emits metrics, so it belongs in a metrics pipeline. This is the pipeline the Agent generates, simplified:

```yaml
receivers:
  elasticmonitoringreceiver:
    interval: 60s
processors:
  elasticmonitoringprocessor:
    exporter_names:
      elasticsearch/1: elasticsearch-default
connectors:
  elasticmonitoringconnector:
    event_template: {...}
    input_event_template: {...}
exporters:
  file:
    path: ./elastic-agent-metrics.ndjson
  elasticsearch/monitoring:
    # ...
service:
  pipelines:
    metrics:
      receivers: [elasticmonitoringreceiver]
      processors: [elasticmonitoringprocessor]
      exporters: [file, elasticmonitoringconnector]
    logs:
      receivers: [elasticmonitoringconnector]
      exporters: [elasticsearch/monitoring]
```
