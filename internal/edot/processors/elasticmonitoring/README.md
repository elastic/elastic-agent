### elasticmonitoringprocessor

> **NOTE**: This component is for **internal use only**. Its behavior and exposed metrics may change without notice, and backward compatibility is not guaranteed.

The `elasticmonitoringprocessor` turns raw Collector internal telemetry, as emitted by the
[`elasticmonitoringreceiver`](../../receivers/elasticmonitoring/README.md), into monitoring events that use Beats field
names. The [`elasticmonitoringconnector`](../../connectors/elasticmonitoring/README.md) then turns those events into
Beats-format documents.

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

There's one `exporter` event per `elasticsearch`, `kafka`, or `logstash` exporter. Exporters of other types don't
produce `exporter` events. The source metrics are read from scopes with `otelcol.component.kind: exporter`, and only
integer data points are used. Values for the same exporter are summed, except queue capacity, which is overwritten
rather than summed. Which fields are reported depends on the exporter type, because each exporter emits different
metrics.

### Elasticsearch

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

### Kafka

The Kafka exporter uses the same exporterhelper queue and send counters as the Elasticsearch exporter, so the queue
fields, `acked`, and `dropped` are derived the same way. The other fields come from the Kafka exporter's own metrics,
which are split by an `outcome` attribute.

| Field | Derived from |
|---|---|
| `beat.stats.libbeat.output.events.failed` | `otelcol_kafka_exporter_records` with `outcome: failure`. These records are returned to exporterhelper, which retries them. Reported as 0 when only successful records were seen. |
| `beat.stats.libbeat.output.write.bytes` | `otelcol_kafka_exporter_bytes` with `outcome: success`, the compressed size of batches the broker accepted |

`total`, `active`, and `batches` aren't reported. The Kafka exporter has no count of the records handed to the
client, and its only per-request metric is a histogram, which the
[`elasticmonitoringreceiver`](../../receivers/elasticmonitoring/README.md) doesn't convert.

### Logstash

The Logstash exporter doesn't use exporterhelper. Instead, it records what the Beats Logstash output reports about
its own work as `otelcol.logstash.*` metrics, so each field has a direct source.

| Field | Derived from |
|---|---|
| `beat.stats.libbeat.output.events.batches` | `otelcol.logstash.batches` |
| `beat.stats.libbeat.output.events.total` | `otelcol.logstash.events.processed` |
| `beat.stats.libbeat.output.events.acked` | `otelcol.logstash.events.acked` |
| `beat.stats.libbeat.output.events.failed` | `otelcol.logstash.events.failed` |
| `beat.stats.libbeat.output.events.dropped` | `otelcol.logstash.events.dropped` |
| `beat.stats.libbeat.output.events.duplicates` | `otelcol.logstash.events.duplicates` |
| `beat.stats.libbeat.output.events.dead_letter` | `otelcol.logstash.events.dead_letter` |
| `beat.stats.libbeat.output.events.active` | `otelcol.logstash.events.active` |
| `beat.stats.libbeat.output.write.bytes` | `otelcol.logstash.network.io` with `network.io.direction: transmit` |
| `beat.stats.libbeat.output.read.bytes` | `otelcol.logstash.network.io` with `network.io.direction: receive` |
| `beat.stats.libbeat.output.write.errors` | `otelcol.logstash.network.errors` with `network.io.direction: transmit` |
| `beat.stats.libbeat.output.read.errors` | `otelcol.logstash.network.errors` with `network.io.direction: receive` |

The exporter records its first metrics when it handles its first batch. Until then, it produces no `exporter`
event. After that, every field is reported, as 0 when its source metric hasn't been recorded yet.

`otelcol.logstash.request.duration` isn't converted to `write.latency`: it's a histogram, which the
[`elasticmonitoringreceiver`](../../receivers/elasticmonitoring/README.md) doesn't convert. The queue fields aren't
reported either: with a Logstash output, the only queue is the Beats pipeline queue in the receiver, which `receiver`
events already report.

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

## Example

This is a raw metrics from a Logstash exporter, shown in OTLP JSON and trimmed to a few metrics, as input:

```json
{
  "scope": {
    "name": "github.com/elastic/beats/v7/x-pack/otel/exporter/logstashexporter",
    "attributes": [
      { "key": "otelcol.component.kind", "value": { "stringValue": "exporter" } },
      { "key": "otelcol.component.id", "value": { "stringValue": "logstash/_agent-component/default" } }
    ]
  },
  "metrics": [
    {
      "name": "otelcol.logstash.events.processed",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "107" }] }
    },
    {
      "name": "otelcol.logstash.events.acked",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "100" }] }
    },
    {
      "name": "otelcol.logstash.events.active",
      "sum": { "aggregationTemporality": 2, "isMonotonic": false, "dataPoints": [{ "asInt": "7" }] }
    },
    {
      "name": "otelcol.logstash.network.io",
      "sum": {
        "aggregationTemporality": 2,
        "isMonotonic": true,
        "dataPoints": [
          { "asInt": "4096", "attributes": [{ "key": "network.io.direction", "value": { "stringValue": "transmit" } }] },
          { "asInt": "64", "attributes": [{ "key": "network.io.direction", "value": { "stringValue": "receive" } }] }
        ]
      }
    }
  ]
}
```

With `exporter_names` mapping `logstash/_agent-component/default` to `logstash-default`, the processor outputs this
event. Fields whose source metric is missing from the input, such as `events.failed`, are reported as 0:

```json
{
  "scope": {
    "name": "github.com/elastic/elastic-agent/internal/edot/internaltelemetry",
    "attributes": [
      { "key": "elastic.monitoring.event.type", "value": { "stringValue": "exporter" } },
      { "key": "component.id", "value": { "stringValue": "logstash-default" } }
    ]
  },
  "metrics": [
    {
      "name": "beat.stats.libbeat.output.events.acked",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "100" }] }
    },
    { "name": "beat.stats.libbeat.output.events.active", "gauge": { "dataPoints": [{ "asInt": "7" }] } },
    {
      "name": "beat.stats.libbeat.output.events.failed",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "0" }] }
    },
    {
      "name": "beat.stats.libbeat.output.events.total",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "107" }] }
    },
    {
      "name": "beat.stats.libbeat.output.read.bytes",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "64" }] }
    },
    {
      "name": "beat.stats.libbeat.output.write.bytes",
      "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": [{ "asInt": "4096" }] }
    }
  ]
}
```

`aggregationTemporality: 2` is cumulative in OTLP JSON. The internal telemetry reader uses the SDK's default
temporality, so every source sum is cumulative. The output event also includes the other Logstash fields. For the
document the [`elasticmonitoringconnector`](../../connectors/elasticmonitoring/README.md#example-output) builds from an
event like this, see its example output.
