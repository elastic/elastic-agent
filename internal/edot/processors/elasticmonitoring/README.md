### elasticmonitoringprocessor

> **NOTE**: This component is for **internal use only**. Its behavior and exposed metrics may change without notice, and backward compatibility is not guaranteed.

The `elasticmonitoringprocessor` turns raw Collector internal telemetry, as emitted by the
[`elasticmonitoringreceiver`](../../receivers/elasticmonitoring/README.md), into monitoring events that use Beats field
names. The [`elasticmonitoringconnector`](../../connectors/elasticmonitoring/README.md) then turns those events into
Beats-format documents. For the full design, see
[Collector internal telemetry monitoring](../../../../docs/otel-internal-telemetry-monitoring.md).

Standalone Beats report these values through their [stats endpoint](https://www.elastic.co/guide/en/beats/filebeat/current/http-endpoint.html#_stats).
Here they are derived from [internal Collector metrics](https://opentelemetry.io/docs/collector/internal-telemetry/),
[internal `elasticsearchexporter` metrics](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/exporter/elasticsearchexporter/documentation.md#internal-telemetry),
and the Beats monitoring registries, to fit the Beats metrics model as closely as possible. Their semantics can differ
from standalone Beats.

## Output shape

Each output `ResourceMetrics` is one monitoring event. Its resource is copied from the input, and it has a single
`ScopeMetrics` with the scope name `github.com/elastic/elastic-agent/internal/edot/internaltelemetry` and these scope
attributes:

| Attribute | Present on | Value |
|---|---|---|
| `elastic.monitoring.event.type` | All events | `exporter`, `receiver`, or `input` |
| `component.id` | All events | The Agent component the event describes |
| `input.id` | `input` events | The input ID |
| `input.type` | `input` events | The input type, when known |

Metric names are Beats field paths. On `receiver` and `input` events, each metric keeps the type, unit, temporality,
and monotonicity of its source metric, and data point attributes are removed because they were only used for grouping.
On `exporter` events, the queue fields and `output.events.active` are gauges, and the other fields are cumulative
monotonic sums. Each data point gets the latest timestamp among the source values it was derived from.

## Configuration

| Setting | Description |
|---|---|
| `exporter_names` | Maps Collector exporter IDs to the `component.id` reported on `exporter` events. The Agent maps each exporter to `<exporter type>-<output name>`, for example `elasticsearch-default`. An exporter that isn't in the map is reported under its exporter ID, and a warning is logged. |

```yaml
processors:
  elasticmonitoringprocessor:
    exporter_names:
      elasticsearch/_agent-component/default: elasticsearch-default
      elasticsearch/_agent-component/monitoring: elasticsearch-monitoring
```

## Exporter events

There's one `exporter` event per exporter whose ID starts with `elasticsearch/`. The source metrics are read from
scopes with `otelcol.component.kind: exporter`, and only integer data points are used. Values for the same exporter
are summed, except queue capacity, which is overwritten rather than summed.

| Field | Derived from |
|---|---|
| `beat.stats.libbeat.pipeline.queue.filled.events` | `otelcol_exporter_queue_size` |
| `beat.stats.libbeat.pipeline.queue.max_events` | `otelcol_exporter_queue_capacity` |
| `beat.stats.libbeat.pipeline.queue.filled.pct` | queue size / queue capacity, when both are present and capacity is above 0 |
| `beat.stats.libbeat.output.events.acked` | `otelcol_exporter_sent_log_records` + `otelcol_exporter_sent_spans` + `otelcol_exporter_sent_metric_points` |
| `beat.stats.libbeat.output.events.dropped` | `otelcol_exporter_send_failed_*` + `otelcol_exporter_enqueue_failed_*`, for log records, spans, and metric points |
| `beat.stats.libbeat.output.events.total` | `otelcol.elasticsearch.docs.processed` + the `otelcol_exporter_enqueue_failed_*` counters |
| `beat.stats.libbeat.output.events.active` | `otelcol.elasticsearch.docs.processed` − acked − `otelcol_exporter_send_failed_*` |
| `beat.stats.libbeat.output.events.failed` | `otelcol.elasticsearch.docs.retried` + `otelcol.elasticsearch.docs.retried_http_request` |
| `beat.stats.libbeat.output.events.batches` | `otelcol.elasticsearch.bulk_requests.count` |
| `beat.stats.libbeat.output.write.bytes` | `otelcol.elasticsearch.flushed.bytes` |

`total` and `active` are only reported when `otelcol.elasticsearch.docs.processed` is present. Enqueue failures never
reach the bulk indexer, so they aren't part of `docs.processed`. They're added to `total` so that
total = acked + dropped + active.

Exporters of other types, such as Logstash or Kafka, don't produce `exporter` events.

## Receiver events

There's one `receiver` event per Agent component. The source metrics come from the Beats RegistryBridge scope
(`github.com/elastic/beats/v7/x-pack/otel/telemetry`), which publishes each Beat receiver's monitoring registry as OTel
instruments and tags each data point with a `receiver` attribute holding the receiver's component ID. Data points that
also carry an `input_id` attribute are left to `input` events.

The field name is built from the registry key:

| Registry key | Field |
|---|---|
| Starts with `libbeat.` | `beat.stats.<key>`, for example `beat.stats.libbeat.output.events.acked` |
| Starts with `<beat>.` | `beat.stats.<key>`, for example `beat.stats.filebeat.harvester.running` |
| Anything else | `beat.stats.<beat>.<key>`, for example `beat.stats.filebeat.pipeline.clients` |

`<beat>` is the receiver type without the `receiver` suffix, for example `filebeat` for `filebeatreceiver`.

## Input events

There's one `input` event per Agent component and input ID, for Filebeat receivers only. The source metrics are
data points with an `input_id` attribute in receiver scopes. Each field is named `filebeat_input.<metric name>`, for
example `filebeat_input.beat.input.events.published`. The input type comes from the `input_type` attribute.

Metrics that describe the Beat process or host rather than the input are skipped: names starting with
`beat.memstats.`, `beat.cpu.`, `beat.handles.`, `beat.runtime.`, `beat.cgroup.`, `system.`, and the
`beat.info.uptime.ms` metric. This list mirrors the RegistryBridge in Beats.

## Component IDs and aggregation

Collector component IDs follow the pattern `<type>/_agent-component/<component ID>`. For `receiver` and `input`
events, the processor takes the Agent component ID and strips the last `/`-separated segment, which is the stream ID.
All receivers that share a base component, for example one receiver per stream or per container, are summed into one
event.
