// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package fleettools

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/kibana"
)

const defaultOutputBody = `{"item":{"id":"` + DefaultFleetOutputID + `","name":"default","is_default":true,` +
	`"hosts":["https://es:9243"],"ca_trusted_fingerprint":"abc","ssl":null,"proxy_id":"proxy-1","preset":"balanced"}}`

func newTestClient(t *testing.T, handler http.HandlerFunc) *kibana.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client, err := kibana.NewClientWithConfigDefault(&kibana.ClientConfig{Host: srv.URL, IgnoreVersion: true}, 0, "test", "", "", "")
	require.NoError(t, err)
	return client
}

func TestCreateESOutputLikeDefault(t *testing.T) {
	var created map[string]any
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			assert.Equal(t, "/api/fleet/outputs/"+DefaultFleetOutputID, r.URL.Path)
			_, _ = w.Write([]byte(defaultOutputBody))
		case http.MethodPost:
			assert.Equal(t, "/api/fleet/outputs", r.URL.Path)
			body, _ := io.ReadAll(r.Body)
			assert.NoError(t, json.Unmarshal(body, &created))
			_, _ = w.Write([]byte(`{}`))
		}
	})

	id, err := CreateESOutputLikeDefault(t.Context(), client, ElasticsearchOutputSettings{
		Preset: OutputPresetLatency, ConfigYAML: "parameters:\n  pretty: \"true\"\n",
	})
	require.NoError(t, err)
	require.NotEmpty(t, id)
	// Only the connection settings are copied, and null ones are skipped.
	require.Equal(t, map[string]any{
		"id":                     id,
		"name":                   id,
		"type":                   "elasticsearch",
		"is_default":             false,
		"is_default_monitoring":  false,
		"hosts":                  []any{"https://es:9243"},
		"ca_trusted_fingerprint": "abc",
		"proxy_id":               "proxy-1",
		"preset":                 "latency",
		"config_yaml":            "parameters:\n  pretty: \"true\"\n",
	}, created)
}

func TestCreateESOutputLikeDefaultFailures(t *testing.T) {
	tests := []struct {
		name       string
		getDefault int
		post       int
		getCreated int
		wantErr    bool
	}{
		{name: "default output cannot be read", getDefault: http.StatusNotFound, wantErr: true},
		{name: "creation is rejected", getDefault: http.StatusOK, post: http.StatusBadRequest, getCreated: http.StatusNotFound, wantErr: true},
		{name: "response of the creation is lost", getDefault: http.StatusOK, post: http.StatusInternalServerError, getCreated: http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/fleet/outputs/"+DefaultFleetOutputID:
					w.WriteHeader(tc.getDefault)
					_, _ = w.Write([]byte(defaultOutputBody))
				case r.Method == http.MethodGet:
					w.WriteHeader(tc.getCreated)
					_, _ = w.Write([]byte(`{}`))
				case r.Method == http.MethodPost:
					w.WriteHeader(tc.post)
					_, _ = w.Write([]byte(`{}`))
				}
			})

			_, err := CreateESOutputLikeDefault(t.Context(), client, ElasticsearchOutputSettings{})
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestAssignOutputLikeDefault(t *testing.T) {
	t.Run("sets the output on the policy", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(defaultOutputBody))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		})

		policy := kibana.AgentPolicy{Name: "test"}
		require.NoError(t, AssignOutputLikeDefault(t.Context(), client, &policy, ElasticsearchOutputSettings{}))
		require.NotEmpty(t, policy.DataOutputID)
		require.Equal(t, policy.DataOutputID, policy.MonitoringOutputID)
	})

	t.Run("leaves the policy as it is when the output cannot be created", func(t *testing.T) {
		client := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})

		policy := kibana.AgentPolicy{Name: "test"}
		require.Error(t, AssignOutputLikeDefault(t.Context(), client, &policy, ElasticsearchOutputSettings{}))
		require.Empty(t, policy.DataOutputID)
		require.Empty(t, policy.MonitoringOutputID)
	})
}
