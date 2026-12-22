## 9.6.0 [elastic-agent-9.6.0-breaking-changes]


::::{dropdown} The Elasticsearch exporter in Elastic Agent configured as an OTel Collector no longer accepts its deprecated settings.
The OTel Collector Contrib Elasticsearch exporter removed the following deprecated settings in v0.165.0:
`mapping::mode`, `retry::max_requests`, `logs_dynamic_index`, `metrics_dynamic_index` and `traces_dynamic_index`.
These settings were already ignored or translated to their replacements.
Refer to [#52027](https://github.com/open-telemetry/opentelemetry-collector-contrib/pull/52027).


For more information, check [#17977](https://github.com/elastic/elastic-agent/pull/17977).

**Impact**<br>If your configuration sets any of the removed settings on an `elasticsearch` exporter,
it fails to load and the Collector does not start.


**Action**<br>Remove the settings from your configuration. Use `retry::max_retries` instead of `retry::max_requests`
(`max_retries` is `max_requests - 1`). To select a mapping mode other than `otel`, use the `X-Elastic-Mapping-Mode`
client metadata key or the `elastic.mapping.mode` scope attribute, and `mapping::allowed_modes` to restrict the
modes that can be selected.

::::

::::{dropdown} HTTP client and server settings in Elastic Agent configured as an OTel Collector no longer accept the deprecated keep-alive settings.
OTel Collector v0.165.0 removed the deprecated top-level keep-alive settings from the shared HTTP
configuration used by HTTP-based receivers, exporters and extensions:
`idle_conn_timeout`, `max_idle_conns`, `max_idle_conns_per_host` and `disable_keep_alives` for HTTP clients,
and `idle_timeout` and `keep_alives_enabled` for HTTP servers.
Refer to [#15973](https://github.com/open-telemetry/opentelemetry-collector/pull/15973).


For more information, check [#17977](https://github.com/elastic/elastic-agent/pull/17977).

**Impact**<br>If your configuration sets any of the removed settings, it fails to load and the Collector does not start.


**Action**<br>Move `idle_conn_timeout`, `max_idle_conns`, `max_idle_conns_per_host` and `idle_timeout` into the `keepalive` section
of the same HTTP settings, for example `keepalive::idle_conn_timeout`. Remove `disable_keep_alives` and `keep_alives_enabled`.

::::

::::{dropdown} The Elasticsearch exporter in Elastic Agent configured as an OTel Collector now retries with at-least-once delivery by default.
In OTel Collector Contrib v0.166.0, the `elasticsearch` exporter changed its retry defaults.
It now retries requests that fail with a transport error or an HTTP client timeout,
`retry::retry_on_status` defaults to `[400, 401, 403, 404, 409, 429, 500, 502, 503, 504]`
(previously `[429]`), and `retry::retry_on_document_status` defaults to `[429, 500, 502, 503, 504]`
instead of following `retry::retry_on_status`. HTTP client timeouts are always retried.
Elasticsearch outputs that Elastic Agent translates for the OTel runtime are not affected,
because Elastic Agent sets both lists explicitly.
Refer to [#52551](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/52551).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>If your configuration relies on the exporter's default retry settings, the exporter retries more failures,
which can produce duplicate documents.


**Action**<br>To restore the earlier status code defaults, set both `retry::retry_on_status` and `retry::retry_on_document_status` to `[429]`.
This doesn&#39;t stop retries on HTTP client timeouts, which are always retried.
If you set `retry::retry_on_status` without `retry::retry_on_document_status`, also set
`retry::retry_on_document_status` to the same list.

::::

::::{dropdown} The Azure Monitor receiver in Elastic Agent configured as an OTel Collector now reports metric units in UCUM.
In OTel Collector Contrib v0.166.0, the `azure_monitor` receiver converts Azure Monitor metric units
to UCUM, for example `Bytes` to `By`.
Refer to [#52325](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/52325).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>Dashboards, alerts, queries or processors that match on the previous unit strings no longer match.


**Action**<br>Update anything that matches on Azure Monitor metric units to use the UCUM units.

::::

::::{dropdown} The Azure encoding extension in Elastic Agent configured as an OTel Collector no longer emits the `error.message` attribute.
In OTel Collector Contrib v0.166.0, the `extension.azureencoding.EmitV1LogConventions` and
`extension.azureencoding.DontEmitV0LogConventions` feature gates of the `azure_encoding` extension
are stable and can no longer be disabled. The extension always emits `exception.message` and
no longer emits the deprecated `error.message` attribute.
Refer to [#52858](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/52858).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>Dashboards, alerts, queries, ingest pipelines or processors that use `error.message` from Azure logs
decoded by the extension no longer find it.


**Action**<br>Use `exception.message` instead of `error.message`.

::::

::::{dropdown} The Prometheus remote write receiver in Elastic Agent configured as an OTel Collector rejects requests that don't follow the protocol.
In OTel Collector Contrib v0.166.0, the `prometheus_remote_write` receiver enforces the HTTP POST method,
`snappy` block-format `Content-Encoding`, `Content-Type` parsing with `mode` validation and `Accept`
headers on `415` responses. `compression_algorithms` now defaults to `["snappy"]`, and the `snappy`
decoder rejects framed Snappy streams with `400 Bad Request`.
Refer to [#53273](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/53273).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>Senders that use another encoding or framed Snappy streams have their requests rejected.


**Action**<br>Configure `compression_algorithms` explicitly for encodings other than `snappy`,
or enable `x-snappy-framed` for framed Snappy streams.

::::

::::{dropdown} The Kafka receiver in Elastic Agent configured as an OTel Collector no longer accepts `partition_processing.max_buffered_batches`.
In OTel Collector Contrib v0.166.0, the deprecated `partition_processing.max_buffered_batches` option
of the `kafka` receiver is removed.
Refer to [#52922](https://github.com/open-telemetry/opentelemetry-collector-contrib/pull/52922).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>The Collector fails to start if the configuration sets `partition_processing.max_buffered_batches`.


**Action**<br>Use `partition_processing.max_prefetch.batches` instead.

::::

::::{dropdown} The AWS S3 receiver in Elastic Agent configured as an OTel Collector limits decompressed objects to 256 MiB by default.
In OTel Collector Contrib v0.166.0, the `aws_s3` receiver limits the decompressed objects that
non-streaming decoders buffer with `s3downloader.max_unmarshal_size`, which defaults to 256 MiB.
Streaming decoders are not subject to this limit.
Refer to [#53137](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/53137).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>Objects larger than the limit that use a non-streaming decoder are no longer processed.


**Action**<br>Increase `s3downloader.max_unmarshal_size` for larger objects.

::::

::::{dropdown} The resource detection processor in Elastic Agent configured as an OTel Collector reports `gcp.cloud_run.job.task_index` as an integer.
In OTel Collector Contrib v0.166.0, the `gcp` detector of the `resource_detection` processor emits
`gcp.cloud_run.job.task_index` as an integer instead of a string.
Refer to [#52807](https://github.com/open-telemetry/opentelemetry-collector-contrib/pull/52807).


For more information, check [#18291](https://github.com/elastic/elastic-agent/pull/18291).

**Impact**<br>Mappings, queries or processors that expect `gcp.cloud_run.job.task_index` to be a string can fail
or stop matching.


**Action**<br>Treat `gcp.cloud_run.job.task_index` as an integer.

::::
