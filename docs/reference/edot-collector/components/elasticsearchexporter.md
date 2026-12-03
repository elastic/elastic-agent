---
navigation_title: Elasticsearch exporter
description: The Elasticsearch exporter is an OpenTelemetry Collector component that sends telemetry data to Elasticsearch.
applies_to:
  stack: ga
  serverless:
    observability: ga
products:
  - id: cloud-serverless
  - id: observability
  - id: edot-collector
---

# Elasticsearch exporter

The {{es}} exporter is an OpenTelemetry Collector component that sends logs, metrics, and traces to {{es}}. The exporter supports multiple mapping modes and provides flexible configuration options for data routing, authentication, and performance tuning.

## Get started

To use the {{es}} exporter, include it in the exporter definitions of the [Collector configuration](/reference/edot-collector/config/index.md). The exporter is already included in the [default configuration](/reference/edot-collector/config/default-config-standalone.md).

## Configuration

The {{es}} exporter supports various configuration options for connecting to {{es}}, mapping data, and optimizing performance.

### Connection settings

You must specify exactly one of the following connection methods:

- `endpoint`: A single {{es}} URL. For example, `https://elasticsearch:9200`.
- `endpoints`: A list of {{es}} URLs for round-robin load balancing.
- `cloudid`: An [Elastic Cloud ID](docs-content://deploy-manage/deploy/elastic-cloud/find-cloud-id.md) for connecting to {{ecloud}}.

If none of the previous settings are specified, the exporter relies on the `ELASTICSEARCH_URL` environment variable.

### Authentication settings

The exporter supports standard OpenTelemetry [authentication configuration](https://github.com/open-telemetry/opentelemetry-collector/blob/main/config/configauth/README.md#authentication-configuration). You can also use these simplified authentication options:

- `user` and `password`: For HTTP Basic Authentication
- `api_key`: For [Elasticsearch API key authentication](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-security-create-api-key) 

:::{admonition} Authentication to and from the EDOT Collector

{{es}} exporter authentication settings (as covered in this section) enable _outbound_ communication from the EDOT Collector to {{es}} for bulk indexing.

This is different from the _`apikeyauth`_ used to authenticate _incoming_ OTLP/SDK traffic to the EDOT Collector as covered in [Authentication methods for the EDOT Collector](/reference/edot-collector/config/authentication-methods.md).

Using the same key for both inbound and outbound authentication is possible with additional configuration, but is _not_ recommended from a security perspective. 
:::

:::{note} Authentication to and from {{agent}}

The `api_key` setting on the {{es}} exporter controls outbound authentication from {{agent}} to {{es}} for bulk indexing. This is separate from the `apikeyauth` extension, which authenticates incoming OTLP traffic from SDKs to {{agent}}. 

Using the same API key for both inbound and outbound authentication is not recommended from a security perspective. Use separate keys with the minimum required privileges for each purpose.

Refer to [Authentication methods for {{agent}}](/reference/edot-collector/config/authentication-methods.md) for details.
:::

#### Creating an API key for the {{es}} exporter

The API key used in the `api_key` setting authenticates bulk indexing requests to {{es}}. The key must have index-level privileges on the data streams that the exporter writes to.

For logs, metrics, and traces (the default signals) {{agent}} writes to OTel-native data streams matching `logs-*-*`, `metrics-*-*`, and `traces-*-*`. Bulk indexing requires the following index privileges:

- `auto_configure`: Allows automatic creation and configuration of data stream templates.
- `create_doc`: Allows writing documents using the Bulk API.

If you turn on [{{es}} node discovery](#es-node-discovery), the key also needs the `monitor` cluster privilege. Without it, discovery fails with a 403 that is only visible in the {{agent}} logs.

:::{note}
Profiling data requires [universal profiling](docs-content://solutions/observability/infra-and-hosts/get-started-with-universal-profiling.md#profiling-configure-data-ingestion) to be configured in {{es}} separately, which manages its own index setup and permissions. The following API key example covers logs, metrics, and traces only.
:::

Create the API key using the {{es}} Security API:

::::{dropdown} Example: Create an API key for the {{es}} exporter
```console
POST /_security/api_key
{
  "name": "edot-collector-exporter",
  "role_descriptors": {
    "edot_writer": {
      "cluster": [],
      "indices": [
        {
          "names": ["logs-*-*", "metrics-*-*", "traces-*-*"],
          "privileges": ["auto_configure", "create_doc"]
        }
      ]
    }
  }
}
```

The response includes an `encoded` field. Use that value as the `api_key` in your exporter configuration.

:::{note}
If you write to custom data streams or indices outside the default patterns, add those patterns to the `names` list with the same privileges.
:::

::::

### TLS and security settings

The exporter supports standard OpenTelemetry TLS configuration for secure connections. You can configure TLS certificates, client authentication, and other security settings through the standard [TLS configuration options](https://github.com/open-telemetry/opentelemetry-collector/blob/main/config/configtls/README.md#tls-configuration-settings).

#### {{ecloud}} and serverless

For {{ecloud}} and {{serverless-full}}, TLS is enforced automatically and certificates are signed by a public CA trusted by default on most systems. You can omit the `tls` block entirely, or set it explicitly as shown:

```yaml subs=true
exporters:
  elasticsearch:
    endpoint: "https://my-deployment.es.us-east-1.aws.elastic-cloud.com:443"
    api_key: "${ELASTIC_API_KEY}"
    tls:
      insecure: false
```

#### Self-managed with a custom or self-signed CA

For self-managed {{es}} deployments using a private CA or self-signed certificate, provide the CA certificate file so the exporter can verify the server:

```yaml subs=true
exporters:
  elasticsearch:
    endpoint: "https://elasticsearch:9200"
    api_key: "${ELASTIC_API_KEY}"
    tls:
      insecure: false
      ca_file: "/path/to/ca.crt"
```

The `ca_file` path must be readable by the {{agent}} process. Setting `ca_file` replaces the system trust store rather than adding to it, so if the same exporter also needs to trust publicly-signed certificates, set `include_system_ca_certs_pool: true` as well. To skip verification entirely during testing, you can set `insecure_skip_verify: true`, but this is not recommended for production.

#### Mutual TLS (mTLS)

For self-managed deployments that require client certificate authentication:

```yaml subs=true
exporters:
  elasticsearch:
    endpoint: "https://elasticsearch:9200"
    api_key: "${ELASTIC_API_KEY}"
    tls:
      insecure: false
      ca_file: "/path/to/ca.crt"
      cert_file: "/path/to/client.crt"
      key_file: "/path/to/client.key"
```

## Mapping modes

The exporter uses the `otel` mapping mode by default. In this mode, the {{es}} Exporter stores documents in Elastic's preferred OTel-native schema. Documents use the original attribute names and closely follow the event structure from the OTLP events.

:::{note}
The exporter supports other mapping modes (`ecs`, `bodymap`, `none`, `raw`), but using these modes is not officially supported by {{agent}}. To select the mapping mode of a request, use the `X-Elastic-Mapping-Mode` client metadata key or the `elastic.mapping.mode` scope attribute. Use `mapping::allowed_modes` to restrict the modes that can be selected.

{applies_to}`stack: removed 9.5` The `mapping::mode` setting is removed in versions 9.5.8, 9.6.1, and later. If your configuration sets it, remove the setting. Otherwise, the Collector fails to start.
:::

## Document routing

Documents are statically or dynamically routed to the target index or data stream. The first routing mode that applies is used, in the following order:

### Static mode

Static mode routes documents to `logs_index` for log records, `metrics_index` for data points, and `traces_index` for spans, if these configs aren't empty respectively.

### Dynamic mode (index attribute)

Dynamic mode (Index attribute) routes documents to index name specified in `elasticsearch.index` attribute, with the following order of precedence: log record / data point / span attribute -> scope attribute -> resource attribute if the attribute exists.

### Dynamic mode (data stream routing)

Dynamic mode (Data stream routing) routes documents to data stream constructed from `${data_stream.type}-${data_stream.dataset}-${data_stream.namespace}`,
where `data_stream.type` is `logs` for log records, `metrics` for data points, and `traces` for spans, and is static. The following rules apply:

- `data_stream.dataset` or `data_stream.namespace` in attributes, with the following order of precedence: log record / data point / span attribute -> scope attribute -> resource attribute
- Otherwise, if the scope name matches the `/receiver/(\w*receiver)` regular expression, `data_stream.dataset` is the first capture group.
- Otherwise, `data_stream.dataset` falls back to `generic` and `data_stream.namespace` falls back to `default`.

If the mapping mode is set to `bodymap`, the `data_stream.type` field can be dynamically set from attributes. The resulting documents contain the corresponding `data_stream.*` fields. Refer to [Data Stream Fields](ecs://reference/ecs-data_stream.md) for the restrictions applied to the data stream fields.

### Document routing settings

These settings allow you to customize document routing:

| Setting | Default | Description |
|---------|---------|-------------|
| `logs_index` | - | The index or data stream name to publish logs (and span events in OTel mapping mode) to. Should be empty unless all logs are to be sent to the same index. |
| `metrics_index` | - | The index or data stream name to publish metrics to. Should be empty unless all metrics should be sent to the same index. |
| `traces_index` | - | The index or data stream name to publish traces to. Should be empty unless all traces should be sent to the same index. |
| `logstash_format::enabled` | `false` | Turns on or off Logstash format compatibility. When active, the index name is composed using the dynamic routing rules as prefix and the date as suffix. For example, `logs-generic-default-YYYY.MM.DD`. |
| `logstash_format::prefix_separator` | `-` | Set a separator between logstash prefix and date. |
| `logstash_format::date_format` | `%Y.%m.%d` | Time format based on strftime to generate the second part of the index name. |
| `logs_dynamic_id::enabled` | `false` | Turns on or off dynamic ID for log records. If `elasticsearch.document_id` exists and isn't empty in log record attributes, it's used as the document ID. Otherwise, {{es}} generates the ID. The attribute is removed from the final document when using `otel` mapping mode. |

### Document routing exceptions

When using the default OpenTelemetry mapping mode, additional handling is applied to the previous document routing rules:

1. Static mode: Span events are separate documents routed to `logs_index` if non-empty.
2. Dynamic - Index attribute mode: Span events are separate documents routed using attribute `elasticsearch.index`, with the following order of precedence: span event attribute -> scope attribute -> resource attribute if the attribute exists.
3. Dynamic - Data stream routing mode: For all documents, `data_stream.dataset` always ends with `.otel`. Span events are separate documents that have `data_stream.type: logs` and are routed using data stream attributes, with the following order of precedence: span event attribute -> scope attribute -> resource attribute.

The `elasticsearch.index` attribute is removed from the final document if it exists.

## Performance and batching

### Queuing and batching

```{applies_to}
stack: ga 9.3
```

The {{es}} exporter supports the common `sending_queue` settings, which enable both queuing and batching. The default sending queue is configured to do async batching with the following configuration:

```yaml
sending_queue:
  enabled: true
  sizer: requests
  num_consumers: 10
  queue_size: 10
  block_on_overflow: true
  wait_for_result: false
  batch:
    flush_timeout: 10s
    min_size: 1e+6
    max_size: 5e+6
    sizer: bytes
```

The default configurations are chosen to be closer to the defaults with the exporter's previous built-in batching feature. For more details on the `sending_queue` settings, refer to the [`exporterhelper` documentation](https://github.com/open-telemetry/opentelemetry-collector/blob/main/exporter/exporterhelper/README.md).

You can customize the sending queue configuration:

```yaml subs=true
exporters:
  elasticsearch:
    endpoint: https://elasticsearch:9200
    sending_queue:
      enabled: true
      batch:
        min_size: 1000
        max_size: 10000
        flush_timeout: 5s
        sizer: items
```

### Deprecated batcher configuration

```{applies_to}
stack: ga 9.0-9.1, deprecated =9.2, removed 9.3
```

:::{warning}
The `batcher` configuration is removed in {{agent}} 9.3. Use `sending_queue::batch` instead.
:::

Batching can be enabled and configured with the `batcher` section, using [common `batcher` settings](https://github.com/open-telemetry/opentelemetry-collector/blob/main/exporter/exporterhelper/internal/queue_sender.go).

- `batcher`:
  - `enabled` (default=unset): Enable batching of requests into 1 or more bulk requests. On a batcher flush, it is possible for a batched request to be translated to more than 1 bulk request due to `flush::bytes`.
  - `sizer` (default=items): Unit of `min_size` and `max_size`. Currently supports only "items", in the future will also support "bytes".
  - `min_size` (default=5000): Minimum batch size to be exported to {{es}}, measured in units according to `batcher::sizer`.
  - `max_size` (default=0): Maximum batch size to be exported to {{es}}, measured in units according to `batcher::sizer`. To limit bulk request size, configure `flush::bytes` instead. :warning: It is recommended to keep `max_size` as 0 as a non-zero value may lead to broken metrics grouping and indexing rejections.
  - `flush_timeout` (default=10s): Maximum time of the oldest item spent inside the batcher buffer, aka "max age of batcher buffer". A batcher flush will happen regardless of the size of content in batcher buffer.

For example:

```yaml
exporters:
  elasticsearch:
    endpoint: https://elasticsearch:9200
    batcher:
      enabled: true
      min_size: 1000
      max_size: 10000
      flush_timeout: 5s
```

## Bulk indexing

The {{es}} exporter uses the [{{es}} Bulk API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk) for indexing documents. Configure the behavior of bulk indexing with the following settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `num_workers` | `runtime.NumCPU()` | Deprecated. Number of workers publishing bulk requests concurrently. This setting configures `sending_queue::num_consumers` if `sending_queue::num_consumers` is not explicitly defined.  |
| `flush::bytes` | `5000000` | Write buffer flush size limit before compression. A bulk request are sent immediately when its buffer exceeds this limit. This value should be much lower than Elasticsearch's `http.max_content_length` config to avoid HTTP 413 Entity Too Large error. Keep this value under 5 MB. |
| `flush::interval` | `10s` | Write buffer flush time limit. |
| `retry::enabled` | `true` | Turns on or off request retry on error. Failed requests are retried with exponential backoff. |
| `retry::max_requests` | - | {applies_to}`stack: removed 9.5` Removed in versions 9.5.8, 9.6.1, and later. Number of HTTP request retries including the initial attempt. If set, `retry::max_retries` is set to `max_requests - 1`. Use `retry::max_retries` instead. |
| `retry::max_retries` | `2` | Number of HTTP request retries. To turn off retries, set `retry::enabled` to `false` instead of setting `max_retries` to `0`. |
| `retry::initial_interval` | `100ms` | Initial waiting time if an HTTP request failed. |
| `retry::max_interval` | `1m` | Max waiting time if an HTTP request failed. |
| `retry::retry_on_status` | `[400, 401, 403, 404, 409, 429, 500, 502, 503, 504]` | Status codes that trigger request-level retries. In versions earlier than 9.5.8 and 9.6.1, the default is `[429]`. |
| `retry::retry_on_document_status` | `[429, 500, 502, 503, 504]` | Status codes that trigger retries for failed documents in a successful bulk HTTP response. In versions earlier than 9.5.8 and 9.6.1, it defaults to the value of `retry::retry_on_status`. |

{applies_to}`stack: ga 9.5.8` The exporter defaults to at-least-once delivery: besides the status codes in the previous table, it retries requests that fail with a transport error or an HTTP client timeout. Timeouts are always retried. Retries can produce duplicate documents.

To restore the earlier status code defaults, set both `retry::retry_on_status` and `retry::retry_on_document_status` to `[429]`. If you set `retry::retry_on_status` and depend on `retry::retry_on_document_status` following it, set `retry::retry_on_document_status` to the same list.

When Elastic Agent translates an Elasticsearch output for the OTel runtime, request-level retries include every `3xx` through `5xx` status except `413`, matching Beats Elasticsearch output behavior. Document-level retries include `429` and `5xx` statuses, so document-level authorization failures do not block unrelated documents.

:::{note}
The `flush::interval` config is ignored when using `sending_queue` ({applies_to}`stack: ga 9.3`) or when the `batcher::enabled` config ({applies_to}`stack: removed 9.3`) is explicitly set.
:::

The [`include_source_on_error`](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk#operation-bulk-include_source_on_error) query parameter allows users to receive the source document in the error response if there were parsing errors in the bulk request. In the exporter, the equivalent configuration is also named `include_source_on_error`.

- `include_source_on_error`:
  - `true`: Turns on bulk index responses to include source document on error.
  - `false`: Turns off including source document on bulk index error responses.
  - `null` (default): Backward-compatible option for older {{es}} versions. By default, the error reason is discarded from bulk index responses entirely. Only the error type is returned.

:::{warning}
The exporter might log error responses containing request payload, causing potential sensitive data to be exposed in logs.
:::

## Ingest pipeline support

Documents can be passed through an [{{es}} Ingest pipeline] before indexing. Use these settings to configure the ingest pipeline:

| Setting | Default | Description |
|---------|---------|-------------|
| `pipeline` | - | ID of an {{es}} Ingest pipeline used for processing documents published by the exporter. |
| `logs_dynamic_pipeline::enabled` | `false` | Turn on or off the dynamic pipeline. If `elasticsearch.ingest_pipeline` attribute exists in log record attributes and isn't empty, it's used as the {{es}} ingest pipeline. This currently only applies to the log signal. The attribute is removed from the final document when using `otel` mapping mode. |

For example:

```yaml subs=true
exporters:
  elasticsearch:
    endpoint: https://elasticsearch:9200
    pipeline: "my-custom-pipeline"
```

## {{es}} node discovery

The {{es}} Exporter regularly checks {{es}} for available nodes. Newly discovered nodes are automatically used for load balancing. 

The following settings are related to node discovery:

- `discover`:
  - `on_start` (optional): If enabled the exporter queries {{es}}
    for all known nodes in the cluster on startup.
  - `interval` (optional): Interval to update the list of {{es}} nodes.

To turn off node discovery, set `discover.interval` to `0`.

## Known limitations

The following are some known limitations of the {{es}} exporter:

- Metrics support is currently in development and might have limitations.
- Profile support requires Universal Profiling to be installed in {{es}}.
- Some mapping modes might have reduced functionality for certain telemetry types.
- The `bodymap` mode only supports logs and ignores other telemetry types.


## Known issues

The following are the main known issues with the {{es}} exporter:

| Issue | Cause | Solution |
|-------|-------|----------|
| **version_conflict_engine_exception** | TSDB data streams require unique documents per timestamp. Occurs with OTel mapping mode on {{es}} 8.16+ or ECS mode with system integration streams. | Update to {{es}} version 8.17.6 or later and the {{es}} exporter version 0.124.0 or later, or install a custom component template. Remove batch processors to prevent metric splitting. |
| **flush failed (400) illegal_argument_exception** | OTel mapping mode, which is default from version 0.122.0, requires {{es}} 8.12 or higher. | Upgrade {{es}} to 8.12 or higher or use alternative mapping modes. |

## Troubleshooting

When you encounter issues with the {{es}} exporter, you can try the following:

- Make sure your {{es}} version is compatible with your chosen mapping mode.
- Verify your API keys or credentials are valid and have appropriate permissions.
- Check that your {{es}} cluster supports the required features for your mapping mode.
