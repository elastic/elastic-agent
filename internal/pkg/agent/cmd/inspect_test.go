// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/elastic/beats/v7/pkg/redact"
	"github.com/elastic/elastic-agent/internal/pkg/cli"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/diagnostics"
)

func TestPrintConfigRedactsSecretPathsWithoutCorruptingArraysOrMaps(t *testing.T) {
	cfg := config.MustNewConfigFrom(map[string]any{
		"secret_paths": []any{
			"inputs.0.streams.0.check.response.headers.X-Verify",
			"inputs.0.streams.0.check.response.body.positive.0",
			"inputs.0.streams.0.params.subdomain.example.com",
		},
		"inputs": []any{
			map[string]any{
				"id":   "synthetics-http-1",
				"type": "synthetics/http",
				"streams": []any{
					map[string]any{
						"id": "synthetics/http-stream-1",
						"check": map[string]any{
							"response": map[string]any{
								"headers": map[string]any{
									"X-Verify": "verify-secret",
									"X-Public": "ok",
								},
								"body": map[string]any{
									"positive": []any{"ACK_TOKEN_55", "PUBLIC_OK"},
								},
							},
						},
						"params": map[string]any{
							"subdomain.example.com": "dotted-secret",
							"other":                 "public",
						},
					},
				},
			},
		},
	})

	var out, errOut bytes.Buffer
	streams := &cli.IOStreams{Out: &out, Err: &errOut}

	require.NoError(t, printConfig(cfg, streams))
	assert.Empty(t, errOut.String())
	assert.NotContains(t, out.String(), diagnostics.RedactionMarkerPrefix)

	var parsed map[string]any
	require.NoError(t, yaml.Unmarshal(out.Bytes(), &parsed))

	stream := parsed["inputs"].([]any)[0].(map[string]any)["streams"].([]any)[0].(map[string]any)
	resp := stream["check"].(map[string]any)["response"].(map[string]any)
	assert.Equal(t, map[string]any{
		"X-Verify": redact.REDACTED,
		"X-Public": "ok",
	}, resp["headers"])
	assert.Equal(t, []any{redact.REDACTED, "PUBLIC_OK"}, resp["body"].(map[string]any)["positive"])
	// go-ucfg splits dotted keys on PathSep(".") when building *config.Config;
	// verify the secret value is redacted and no __mark_redact_* markers appear.
	assert.NotContains(t, out.String(), "dotted-secret")
	assert.Equal(t, "public", stream["params"].(map[string]any)["other"])
}
