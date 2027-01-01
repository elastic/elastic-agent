// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package diagnostics

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/elastic/beats/v7/pkg/redact"
	"github.com/elastic/elastic-agent/pkg/control/v2/client"
)

func TestRedactPolicySecrets(t *testing.T) {
	t.Run("redacts maps, primitive arrays, dotted keys, and nested slices without markers", func(t *testing.T) {
		policy := map[string]any{
			"secret_paths": []any{
				"inputs.0.streams.0.check.request.headers.X-Custom-Header",
				"inputs.0.streams.0.check.response.headers.X-Verify",
				"inputs.0.streams.0.check.response.body.positive.0",
				"inputs.0.streams.0.params.subdomain.example.com",
				"inputs.0.streams.0.params.nested.host.value",
				"inputs.0.streams.0.synthetics_args.1",
				"inputs.0.streams.0.request.transforms.0.set.value",
				"outputs.default.custom_field",
			},
			"inputs": []any{
				map[string]any{
					"id":   "synthetics-http-1",
					"type": "synthetics/http",
					"streams": []any{
						map[string]any{
							"id": "synthetics/http-stream-1",
							"check": map[string]any{
								"request": map[string]any{
									"headers": map[string]any{
										"X-Custom-Header": "req-secret",
										"X-Public":        "req-public",
									},
								},
								"response": map[string]any{
									"headers": map[string]any{
										"X-Verify": "resp-secret",
										"X-Other":  "resp-public",
									},
									"body": map[string]any{
										"positive": []any{"ACK_TOKEN_55", "PUBLIC_OK"},
									},
								},
							},
							"params": map[string]any{
								"subdomain.example.com": "dotted-secret",
								"other.example.com":     "dotted-public",
								"nested.host": map[string]any{
									"value":  "nested-dotted-secret",
									"public": "keep-me",
								},
							},
							"synthetics_args": []string{"--public", "--secret=123"},
							"request": map[string]any{
								"transforms": []any{
									map[string]any{
										"set": map[string]any{
											"target": "header.X-Custom",
											"value":  "transform-secret",
										},
									},
								},
							},
						},
					},
				},
			},
			"outputs": map[string]any{
				"default": map[string]any{
					"type":         "elasticsearch",
					"custom_field": "output-secret",
					"hosts":        []any{"https://localhost:9200"},
				},
			},
		}

		var errOut bytes.Buffer
		RedactPolicySecrets(policy, &errOut)
		assert.Empty(t, errOut.String())

		stream := policy["inputs"].([]any)[0].(map[string]any)["streams"].([]any)[0].(map[string]any)
		check := stream["check"].(map[string]any)

		reqHeaders := check["request"].(map[string]any)["headers"].(map[string]any)
		assert.Equal(t, map[string]any{
			"X-Custom-Header": redact.REDACTED,
			"X-Public":        "req-public",
		}, reqHeaders)

		respHeaders := check["response"].(map[string]any)["headers"].(map[string]any)
		assert.Equal(t, map[string]any{
			"X-Verify": redact.REDACTED,
			"X-Other":  "resp-public",
		}, respHeaders)

		positive := check["response"].(map[string]any)["body"].(map[string]any)["positive"]
		assert.Equal(t, []any{redact.REDACTED, "PUBLIC_OK"}, positive)

		params := stream["params"].(map[string]any)
		assert.Equal(t, map[string]any{
			"subdomain.example.com": redact.REDACTED,
			"other.example.com":     "dotted-public",
			"nested.host": map[string]any{
				"value":  redact.REDACTED,
				"public": "keep-me",
			},
		}, params)

		assert.Equal(t, []string{"--public", redact.REDACTED}, stream["synthetics_args"])

		set := stream["request"].(map[string]any)["transforms"].([]any)[0].(map[string]any)["set"].(map[string]any)
		assert.Equal(t, redact.REDACTED, set["value"])
		assert.Equal(t, "header.X-Custom", set["target"])

		defaultOut := policy["outputs"].(map[string]any)["default"].(map[string]any)
		assert.Equal(t, redact.REDACTED, defaultOut["custom_field"])
	})

	t.Run("handles invalid and non-string secret_paths gracefully", func(t *testing.T) {
		policy := map[string]any{
			"secret_paths": "inputs.0.custom_attr",
			"inputs": []any{
				map[string]any{"custom_attr": "value"},
			},
		}
		var errOut bytes.Buffer
		RedactPolicySecrets(policy, &errOut)
		assert.Contains(t, errOut.String(), "invalid secret_paths")
		assert.Equal(t, "value", policy["inputs"].([]any)[0].(map[string]any)["custom_attr"])

		mixed := map[string]any{
			"secret_paths": []any{"inputs.0.custom_attr", 42, "inputs.99.missing"},
			"inputs": []any{
				map[string]any{"custom_attr": "secret"},
			},
		}
		errOut.Reset()
		RedactPolicySecrets(mixed, &errOut)
		assert.Contains(t, errOut.String(), "non-string entry")
		assert.Equal(t, redact.REDACTED, mixed["inputs"].([]any)[0].(map[string]any)["custom_attr"])
	})
}

func TestSecretRedactor_ComputedPolicyWithShiftedAndDynamicInputs(t *testing.T) {
	preConfig := map[string]any{
		"secret_paths": []any{
			"inputs.0.streams.0.custom_var",
			"inputs.1.streams.0.check.response.body.positive.0",
			"inputs.1.streams.0.params.app.example.com",
		},
		"inputs": []any{
			map[string]any{
				"id": "k8s-${kubernetes.container.id}",
				"streams": []any{
					map[string]any{
						"id":         "k8s-stream-${kubernetes.container.id}",
						"custom_var": "${kubernetes.secret}",
					},
				},
			},
			map[string]any{
				"id": "synthetics-http-1",
				"streams": []any{
					map[string]any{
						"id": "synthetics/http-1",
						"check": map[string]any{
							"response": map[string]any{
								"body": map[string]any{
									"positive": []any{"ACK_TOKEN_55"},
								},
							},
						},
						"params": map[string]any{
							"app.example.com": "secret-param",
						},
					},
				},
			},
		},
	}

	redactor := NewSecretRedactor(preConfig, io.Discard)
	require.NotNil(t, redactor)

	// In computed-config, the dynamic k8s input expanded to 2 inputs, shifting
	// synthetics-http-1 from index 1 to index 2.
	computed := map[string]any{
		"secret_paths": preConfig["secret_paths"],
		"inputs": []any{
			map[string]any{
				"id": "k8s-container-a",
				"streams": []any{
					map[string]any{
						"id":         "k8s-stream-container-a",
						"custom_var": "resolved-secret-a",
					},
				},
			},
			map[string]any{
				"id": "k8s-container-b",
				"streams": []any{
					map[string]any{
						"id":         "k8s-stream-container-b",
						"custom_var": "resolved-secret-b",
					},
				},
			},
			map[string]any{
				"id": "synthetics-http-1",
				"streams": []any{
					map[string]any{
						"id": "synthetics/http-1",
						"check": map[string]any{
							"response": map[string]any{
								"body": map[string]any{
									"positive": []any{"ACK_TOKEN_55", "KEEP_ME"},
								},
							},
						},
						"params": map[string]any{
							"app.example.com": "secret-param",
							"other":           "public",
						},
					},
				},
			},
		},
	}

	redactor.RedactComputedPolicy(computed)

	inputs := computed["inputs"].([]any)
	assert.Equal(t, redact.REDACTED, inputs[0].(map[string]any)["streams"].([]any)[0].(map[string]any)["custom_var"])
	assert.Equal(t, redact.REDACTED, inputs[1].(map[string]any)["streams"].([]any)[0].(map[string]any)["custom_var"])

	synthStream := inputs[2].(map[string]any)["streams"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{redact.REDACTED, "KEEP_ME"}, synthStream["check"].(map[string]any)["response"].(map[string]any)["body"].(map[string]any)["positive"])
	assert.Equal(t, redact.REDACTED, synthStream["params"].(map[string]any)["app.example.com"])
	assert.Equal(t, "public", synthStream["params"].(map[string]any)["other"])
}

func TestZipArchiveRedactsSecretPathsAcrossAllDiagnosticFiles(t *testing.T) {
	topPath := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(topPath, "data"), 0o755))

	preConfigYAML := `secret_paths:
  - inputs.0.streams.0.check.response.headers.X-Verify
  - inputs.0.streams.0.check.response.body.positive.0
  - inputs.0.streams.0.params.subdomain.example.com
  - inputs.1.osquery.options
  - outputs.default.custom_header
inputs:
  - id: synthetics-http-1
    type: synthetics/http
    streams:
      - id: synthetics/http-stream-1
        check:
          response:
            headers:
              X-Verify: header-secret
              X-Public: header-public
            body:
              positive:
                - ACK_TOKEN_55
                - PUBLIC_OK
        params:
          subdomain.example.com: dotted-secret
          plain: keep-me
  - id: osquery-1
    type: osquery
    osquery:
      options: osquery-secret
    streams:
      - id: osquery-stream-1
outputs:
  default:
    type: elasticsearch
    custom_header: output-secret
`

	computedConfigYAML := preConfigYAML

	otelMergedYAML := `receivers:
  heartbeatbeatreceiver/_agent-component/synthetics%2Fhttp-default/synthetics-http-1-synthetics%2Fhttp-stream-1:
    heartbeat:
      monitors:
        - id: synthetics/http-stream-1
          check:
            response:
              headers:
                X-Verify: header-secret
                X-Public: header-public
              body:
                positive:
                  - ACK_TOKEN_55
                  - PUBLIC_OK
          params:
            subdomain.example.com: dotted-secret
            plain: keep-me
  osquerybeatreceiver/_agent-component/osquery-default/osquery-1-osquery-stream-1:
    osquerybeat:
      inputs:
        - id: osquery-stream-1
          osquery:
            options: osquery-secret
exporters:
  elasticsearch/_agent-component/default:
    custom_header: output-secret
`

	beatRenderedYAML := `inputs:
  - id: synthetics/http-stream-1
    check:
      response:
        headers:
          X-Verify: header-secret
          X-Public: header-public
        body:
          positive:
            - ACK_TOKEN_55
            - PUBLIC_OK
    params:
      subdomain.example.com: dotted-secret
      plain: keep-me
outputs:
  custom_header: output-secret
`

	agentDiags := []client.DiagnosticFileResult{
		{Filename: "pre-config.yaml", ContentType: "application/yaml", Content: []byte(preConfigYAML), Generated: time.Now()},
		{Filename: "computed-config.yaml", ContentType: "application/yaml", Content: []byte(computedConfigYAML), Generated: time.Now()},
		{Filename: "otel-merged.yaml", ContentType: "application/yaml", Content: []byte(otelMergedYAML), Generated: time.Now()},
	}
	compDiags := []client.DiagnosticComponentResult{
		{
			ComponentID: "elastic-otel-collector",
			Results: []client.DiagnosticFileResult{
				{Filename: "edot/otel-merged-actual.yaml", ContentType: "application/yaml", Content: []byte(otelMergedYAML), Generated: time.Now()},
			},
		},
		{
			ComponentID: "synthetics/http-default",
			Results: []client.DiagnosticFileResult{
				{Filename: "beat-rendered-config.yml", ContentType: "application/yaml", Content: []byte(beatRenderedYAML), Generated: time.Now()},
			},
		},
	}

	var zipBuf bytes.Buffer
	var errOut bytes.Buffer
	require.NoError(t, ZipArchive(&errOut, &zipBuf, topPath, agentDiags, nil, compDiags, true))
	assert.NotContains(t, errOut.String(), "secret_paths")
	assert.NotContains(t, errOut.String(), "Could not redact")

	zr, err := zip.NewReader(bytes.NewReader(zipBuf.Bytes()), int64(zipBuf.Len()))
	require.NoError(t, err)

	readYAML := func(name string) map[string]any {
		t.Helper()
		for _, f := range zr.File {
			if f.Name == name {
				rc, err := f.Open()
				require.NoError(t, err)
				defer rc.Close()
				var doc map[string]any
				require.NoError(t, yaml.NewDecoder(rc).Decode(&doc))
				return doc
			}
		}
		t.Fatalf("file %q not found in zip", name)
		return nil
	}

	// Verify no secret values leaked and no __mark_redact_* keys exist anywhere.
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, err)
		content := string(data)
		assert.NotContains(t, content, "header-secret", "secret leaked in %s", f.Name)
		assert.NotContains(t, content, "ACK_TOKEN_55", "secret leaked in %s", f.Name)
		assert.NotContains(t, content, "dotted-secret", "secret leaked in %s", f.Name)
		assert.NotContains(t, content, "osquery-secret", "secret leaked in %s", f.Name)
		assert.NotContains(t, content, "output-secret", "secret leaked in %s", f.Name)
		assert.NotContains(t, content, RedactionMarkerPrefix, "marker leaked in %s", f.Name)
	}

	// Verify arrays remained arrays (not converted to maps) and non-secret values stayed intact.
	preDoc := readYAML("pre-config.yaml")
	preStream := preDoc["inputs"].([]any)[0].(map[string]any)["streams"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{redact.REDACTED, "PUBLIC_OK"}, preStream["check"].(map[string]any)["response"].(map[string]any)["body"].(map[string]any)["positive"])
	assert.Equal(t, "header-public", preStream["check"].(map[string]any)["response"].(map[string]any)["headers"].(map[string]any)["X-Public"])
	assert.Equal(t, "keep-me", preStream["params"].(map[string]any)["plain"])
	assert.Equal(t, redact.REDACTED, preStream["params"].(map[string]any)["subdomain.example.com"])

	beatDoc := readYAML("components/synthetics-http-default/beat-rendered-config.yml")
	beatInput := beatDoc["inputs"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{redact.REDACTED, "PUBLIC_OK"}, beatInput["check"].(map[string]any)["response"].(map[string]any)["body"].(map[string]any)["positive"])
	assert.Equal(t, "header-public", beatInput["check"].(map[string]any)["response"].(map[string]any)["headers"].(map[string]any)["X-Public"])
	assert.Equal(t, "keep-me", beatInput["params"].(map[string]any)["plain"])
	assert.Equal(t, redact.REDACTED, beatDoc["outputs"].(map[string]any)["custom_header"])

	otelDoc := readYAML("components/elastic-otel-collector/edot/otel-merged-actual.yaml")
	synthRecv := otelDoc["receivers"].(map[string]any)["heartbeatbeatreceiver/_agent-component/synthetics%2Fhttp-default/synthetics-http-1-synthetics%2Fhttp-stream-1"].(map[string]any)
	monitor := synthRecv["heartbeat"].(map[string]any)["monitors"].([]any)[0].(map[string]any)
	assert.Equal(t, []any{redact.REDACTED, "PUBLIC_OK"}, monitor["check"].(map[string]any)["response"].(map[string]any)["body"].(map[string]any)["positive"])
	assert.Equal(t, redact.REDACTED, monitor["params"].(map[string]any)["subdomain.example.com"])
	assert.Equal(t, "keep-me", monitor["params"].(map[string]any)["plain"])
}
