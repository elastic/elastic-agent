---
navigation_title: Use the contrib Collector
description: Learn how to send data to Elastic Observability using the contrib OpenTelemetry Collector instead of Elastic Agent.
applies_to:
  stack:
  serverless:
    observability:
  product:
    edot_collector: ga
products:
  - id: cloud-serverless
  - id: cloud-hosted
  - id: observability
  - id: edot-collector
---

# Send data to {{product.observability}} using the contrib Collector

While {{agent}} provides a streamlined experience with pre-selected components, you can also use the contrib OpenTelemetry Collector or a custom distribution to send data to {{product.observability}}. This approach requires more configuration but gives you more control over your OpenTelemetry setup.

## Overview

The contrib OpenTelemetry Collector is the community-maintained version that provides the foundation for all OpenTelemetry distributions. To configure it to work with {{product.observability}}, you need to:

- Manually select and configure components.
- Set up proper data processing pipelines.
- Handle authentication and connection details.
- Ensure required components have been properly configured in accordance to your use case.

## Deployment scenarios

The configuration requirements vary depending on your use case and the Elastic deployment model you want to send data to. The following sections outline what you need for each scenario.

### {{serverless-full}} [elastic-cloud-serverless]

{{serverless-full}} provides a [{{motlp}}](opentelemetry://reference/managed-inputs/managed-otlp-endpoint.md) that accepts OpenTelemetry data in its native format. This makes it the simplest scenario for using contrib components because scaling and signal processing (for example producing metrics from events) is handled by Elastic.

The following configuration example shows how to send data to the {{motlp}}:

```yaml
exporters:
  otlp:
    endpoint: "https://<motlp-endpoint>"
    headers:
      Authorization: "ApiKey <your-api-key>"

service:
  pipelines:
    traces:
      exporters: [otlp]
    metrics:
      exporters: [otlp]
    logs:
      exporters: [otlp]
```

To find your endpoint and create an API key, refer to [{{motlp}}](opentelemetry://reference/managed-inputs/managed-otlp-endpoint.md).

### {{ech}} [elastic-cloud-hosted-ech]

{{ech}} provides a [{{motlp}}](opentelemetry://reference/managed-inputs/managed-otlp-endpoint.md). Point your contrib Collector OTLP exporter at the endpoint using the same configuration as {{serverless-full}}.

:::{note}
On {{ech}}, the {{motlp}} requires a deployment version 9.0 or later.
:::

If you need local processing before ingest, such as deriving metrics from events in {{product.apm}}, you can set up {{agent}} as a gateway. Refer to [Gateway configuration](/reference/edot-collector/config/default-config-standalone.md#gateway-mode).

### {{product.self}} [self-managed-elastic-stack]

The {{motlp}} is not available for self-managed, {{ece}}, or {{eck}} deployments. With these deployment methods, set up {{agent}} as a gateway. The gateway handles processing required for some use cases, like deriving metrics from events in {{product.apm}}, and writes data directly to {{es}}.

Point your contrib Collector OTLP exporter to the {{agent}} gateway. For sample gateway configurations and guidance on when to use a gateway, refer to [Gateway configuration](/reference/edot-collector/config/default-config-standalone.md#gateway-mode) and [Gateway deployment pattern](/reference/edot-collector/modes.md#edot-collector-as-gateway).

You also need to:

- Point the gateway to your {{es}} instance.
- Configure appropriate security settings.
- Ensure your {{es}} version is compatible.
- Set up proper index templates and mappings.

## Configuration best practices

When using the contrib OpenTelemetry Collector with {{product.observability}}, follow these best practices:

### Resource detection

Always include the `resourcedetectionprocessor` to automatically add host, cloud, and Kubernetes metadata:

```yaml
processors:
  resourcedetection:
    detectors: [env, system, gcp, ecs, ec2, azure, aks, eks, gke]
    timeout: 5s
    override: true
```

### Attribute processing

Use the `attributesprocessor` to ensure consistent attribute naming and add required metadata:

```yaml
processors:
  attributes:
    actions:
      - key: service.name
        value: "your-service-name"
        action: insert
      - key: service.version
        value: "1.0.0"
        action: insert
```

### Batching

Configure the `batchprocessor` for optimal performance:

```yaml
processors:
  batch:
    timeout: 1s
    send_batch_size: 1024
    send_batch_max_size: 2048
```

### Security

For production deployments, always use secure connections:

```yaml
exporters:
  elasticsearch:
    tls:
      insecure: false
      ca_file: "/path/to/ca.crt"
    user: "elastic"
    password: "YOUR_PASSWORD"
```

## Limitations and considerations

Using the contrib OpenTelemetry Collector instead of {{agent}} comes with some trade-offs. Refer to [Elastic Agent compared to the contrib Collector](opentelemetry://reference/compatibility/edot-vs-upstream.md) for more information.

## Next steps

- [Build a custom Collector](/reference/edot-collector/custom-collector.md) for more control.
- [Configure {{agent}}](/reference/edot-collector/config/index.md) for optimal Elastic integration.
- [Learn about {{agent}} components](/reference/edot-collector/components.md) to understand what's included.
- [Explore deployment architectures](opentelemetry://reference/architecture/index.md) for different environments.
