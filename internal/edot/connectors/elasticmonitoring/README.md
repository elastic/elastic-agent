### elasticmonitoringconnector

> **NOTE**: This component is for **internal use only**. Its behavior and exposed metrics may change without notice, and backward compatibility is not guaranteed.

The `elasticmonitoringconnector` is a metrics-to-logs connector. It turns the monitoring events produced by the
[`elasticmonitoringprocessor`](../../processors/elasticmonitoring/README.md) into Beats-format log records, so the
`elasticsearch` exporter can index them into the Agent monitoring data streams. For the full design, see
[Collector internal telemetry monitoring](../../../../docs/otel-internal-telemetry-monitoring.md).

The connector has no state and doesn't compute anything. For each `ResourceMetrics` in the input it:

1. Reads the event type from the `elastic.monitoring.event.type` attribute of the first scope. Events without it are
   dropped with a warning. Events with an unknown type are dropped without one.
2. Clones `event_template` for `exporter` and `receiver` events, or `input_event_template` for `input` events.
3. Sets `component.id` from the scope attribute of the same name. It's written into the template's `component` object,
   replacing the template's value. For `input` events, it also sets `filebeat_input.id` and `filebeat_input.input`
   from the `input.id` and `input.type` scope attributes.
4. Writes the first data point value of every metric to a field named after the metric, for example
   `beat.stats.libbeat.output.events.acked`. These are flat, dotted keys in the log body.
5. Sets `@timestamp`, the log record timestamp, and the observed timestamp to the time of the conversion.
6. Copies `data_stream.dataset`, `data_stream.namespace`, and `data_stream.type` from the event to the log record
   attributes, so the `elasticsearch` exporter routes the document to that data stream.

All records from one input batch are sent in a single `ConsumeLogs` call, in one scope with the
`elastic.mapping.mode: bodymap` attribute. That tells the `elasticsearch` exporter to index each log body as the
document. If the downstream consumer returns an error, the connector logs it and doesn't return it.

## Configuration

| Setting | Description |
|---|---|
| `event_template` | Static fields for every `exporter` and `receiver` event. Set `data_stream.*` here to choose the target data stream. |
| `input_event_template` | Static fields for every `input` event. |

The fields go directly under each setting. The Agent builds both templates in `monitoringEventTemplate` and
`monitoringInputEventTemplate` (`internal/pkg/otel/manager/manager.go`). Its event templates target
`metrics-elastic_agent.elastic_agent-<namespace>`, and its input event templates target
`metrics-elastic_agent.filebeat_input-<namespace>`.

```yaml
connectors:
  elasticmonitoringconnector:
    event_template:
      data_stream:
        type: metrics
        dataset: elastic_agent.elastic_agent
        namespace: default
      event:
        dataset: elastic_agent.elastic_agent
      component:
        binary: elastic-otel-collector
        id: elastic-otel-collector
      metricset:
        name: stats
    input_event_template:
      data_stream:
        type: metrics
        dataset: elastic_agent.filebeat_input
        namespace: default
      event:
        dataset: elastic_agent.filebeat_input
```

The Agent's templates also include `agent.*`, `elastic_agent.*`, and `host.hostname`.

## Example output

The log body of an `exporter` event, using the Agent's templates:

```json
{
  "@timestamp": "2026-12-10T09:00:00.000Z",
  "agent": { "id": "d3b0...", "name": "my-host", "version": "9.6.0" },
  "component": { "binary": "elastic-otel-collector", "id": "elasticsearch-default" },
  "data_stream": { "dataset": "elastic_agent.elastic_agent", "namespace": "default", "type": "metrics" },
  "elastic_agent": { "id": "d3b0...", "process": "elastic-otel-collector", "snapshot": false, "version": "9.6.0" },
  "event": { "dataset": "elastic_agent.elastic_agent" },
  "host": { "hostname": "my-host" },
  "metricset": { "name": "stats" },
  "beat.stats.libbeat.output.events.acked": 4,
  "beat.stats.libbeat.output.events.active": 0,
  "beat.stats.libbeat.output.events.batches": 10,
  "beat.stats.libbeat.output.events.dropped": 2,
  "beat.stats.libbeat.output.events.failed": 4,
  "beat.stats.libbeat.output.events.total": 6,
  "beat.stats.libbeat.output.write.bytes": 1968,
  "beat.stats.libbeat.pipeline.queue.filled.events": 0,
  "beat.stats.libbeat.pipeline.queue.filled.pct": 0,
  "beat.stats.libbeat.pipeline.queue.max_events": 3200
}
```

An `input` event has the input template's fields plus `filebeat_input.id`, `filebeat_input.input`, and
`filebeat_input.*` metric fields, for example `filebeat_input.beat.input.events.published`.
