# Azure Identity Federation Extension

Resolves Azure credentials for Elastic managed integrations. Azure-SDK-based components
consume them through their `auth.authenticator` option.

This extension is intended for Elastic-managed deployments and is not meant to be
configured by hand.

## Configuration

| Parameter   | Required | Description |
| ----------- | -------- | ----------- |
| `tenant_id` | yes      | Microsoft Entra tenant that holds the identity. |
| `client_id` | yes      | Client ID of the app registration or user-assigned managed identity that carries the federated identity credential. |

## Example

```yaml
extensions:
  azureidentityfederation:
    tenant_id: 00000000-0000-0000-0000-000000000000
    client_id: 11111111-1111-1111-1111-111111111111

receivers:
  azure_monitor:
    auth:
      authenticator: azureidentityfederation

service:
  extensions: [azureidentityfederation]
```
