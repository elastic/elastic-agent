// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/protection"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

func TestFilterActionData(t *testing.T) {
	data := json.RawMessage(`{"space_id":"default","action":"request","params":{"headers":{"X-Api-Key":"secret"}}}`)

	tests := map[string]struct {
		data   json.RawMessage
		fields []string
		want   string
	}{
		"keeps only listed fields": {
			data:   data,
			fields: []string{"space_id", "input_id", "action"},
			want:   `{"space_id":"default","action":"request"}`,
		},
		"empty list drops everything": {
			data: data,
			want: `{}`,
		},
		"non-object data is replaced": {
			data:   json.RawMessage(`"Bearer secret"`),
			fields: []string{"space_id"},
			want:   `{}`,
		},
		"missing data": {
			fields: []string{"space_id"},
			want:   `{}`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := filterActionData(tc.data, tc.fields)
			assert.JSONEq(t, tc.want, string(got))
			assert.NotContains(t, string(got), "secret")
		})
	}
}

func TestFindUnitForAction(t *testing.T) {
	inputUnit := func(id, inputType, inputID string) component.Unit {
		return component.Unit{ID: id, Type: client.UnitTypeInput, Config: &proto.UnitExpectedConfig{Id: inputID, Type: inputType}}
	}
	state := coordinator.State{Components: []runtime.ComponentComponentState{
		{Component: component.Component{ID: "cel-default", Units: []component.Unit{
			inputUnit("cel-default-cel-github-pp1", "cel", "cel-github-pp1"),
			inputUnit("cel-default-cel-jira-pp2", "cel", "cel-jira-pp2"),
			{ID: "cel-default", Type: client.UnitTypeOutput},
		}}},
	}}

	tests := map[string]struct {
		inputID  string
		wantUnit string
		wantOK   bool
	}{
		"no input id picks first unit": {"", "cel-default-cel-github-pp1", true},
		"input id picks its unit":      {"cel-jira-pp2", "cel-default-cel-jira-pp2", true},
		"unknown input id":             {"cel-other-pp3", "", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, unit, ok := findUnitForAction(state, "cel", tc.inputID)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantUnit, unit.ID)
		})
	}
}

func TestActionInputID(t *testing.T) {
	assert.Equal(t, "cel-jira-pp2", actionInputID(json.RawMessage(`{"input_id":"cel-jira-pp2","action":"x"}`)))
	assert.Empty(t, actionInputID(json.RawMessage(`{"query":"select 1"}`)))
	assert.Empty(t, actionInputID(json.RawMessage(`not json`)))
	assert.Empty(t, actionInputID(nil))
}

func TestVerifySignedAppAction(t *testing.T) {
	const agentID = "agent-1"
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	priv, key := genSignKey(t)
	_, otherKey := genSignKey(t)

	signed := func(overrides map[string]any) *fleetapi.Signed {
		payload := map[string]any{
			"action_id":  "action-1",
			"type":       fleetapi.ActionTypeInputAction,
			"input_type": "http_action",
			"agents":     []string{agentID},
			"expiration": now.Add(time.Minute).Format(time.RFC3339Nano),
			"data":       map[string]any{"action": "request"},
		}
		maps.Copy(payload, overrides)
		data, err := json.Marshal(payload)
		require.NoError(t, err)
		hash := sha256.Sum256(data)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, hash[:])
		require.NoError(t, err)
		return &fleetapi.Signed{
			Data:      base64.StdEncoding.EncodeToString(data),
			Signature: base64.StdEncoding.EncodeToString(sig),
		}
	}
	tampered := signed(nil)
	tampered.Data = base64.StdEncoding.EncodeToString([]byte(`{"action_id":"action-1"}`))

	tests := map[string]struct {
		signed  *fleetapi.Signed
		key     []byte
		wantErr error
	}{
		"valid":                     {signed(nil), key, nil},
		"expired within clock skew": {signed(map[string]any{"expiration": now.Add(-time.Minute).Format(time.RFC3339)}), key, nil},
		"expired":                   {signed(map[string]any{"expiration": now.Add(-time.Hour).Format(time.RFC3339)}), key, errSignedActionExpired},
		"no expiration":             {signed(map[string]any{"expiration": ""}), key, errSignedActionNoExpiration},
		"not signed":                {nil, key, protection.ErrNotSigned},
		"not signed, no key":        {nil, nil, errNoSignatureValidationKey},
		"signed, no key":            {signed(nil), nil, errNoSignatureValidationKey},
		"other key":                 {signed(nil), otherKey, protection.ErrInvalidSignature},
		"tampered":                  {tampered, key, protection.ErrInvalidSignature},
		"other agent":               {signed(map[string]any{"agents": []string{"agent-2"}}), key, protection.ErrNonMatchingAgentID},
		"other action":              {signed(map[string]any{"action_id": "action-2"}), key, protection.ErrNonMatchingActionID},
		"other input type":          {signed(map[string]any{"input_type": "endpoint"}), key, errNonMatchingInputType},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			action := &fleetapi.ActionApp{
				ActionID:   "action-1",
				ActionType: fleetapi.ActionTypeInputAction,
				InputType:  "http_action",
				Data:       json.RawMessage(`{"action":"changed after signing"}`),
				Signature:  tc.signed,
			}
			data, err := verifySignedAppAction(action, tc.key, agentID, now)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, data)
				return
			}
			require.NoError(t, err)
			assert.JSONEq(t, `{"action":"request"}`, string(data))
		})
	}
}

// TestAppActionHandlerRequiresSignature uses the shipped spec file, so that it
// also covers which inputs require signed actions.
func TestAppActionHandlerRequiresSignature(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "edot", "spec.yml"))
	require.NoError(t, err)
	spec, err := component.LoadSpec(raw)
	require.NoError(t, err)
	inputs := make([]component.InputRuntimeSpec, 0, len(spec.Inputs))
	for _, input := range spec.Inputs {
		inputs = append(inputs, component.InputRuntimeSpec{InputType: input.Name, Spec: input})
	}
	specs, err := component.NewRuntimeSpecs(component.PlatformDetail{
		Platform: component.Platform{OS: component.Linux, Arch: component.AMD64, GOOS: component.Linux},
	}, inputs)
	require.NoError(t, err)

	log, _ := loggertest.New("")
	coord := coordinator.New(log, configuration.DefaultConfiguration(), logger.DefaultLogLevel, &info.AgentInfo{},
		specs, nil, nil, nil, nil, nil, nil, nil, true, nil, nil, nil, nil)

	tests := map[string]struct {
		wantError string
		wantData  string
	}{
		"http_action": {
			wantError: "action failed signature verification",
			wantData:  `{"input_id":"input-1","action":"request"}`,
		},
		"cel": {
			wantError: "matching app is not found for action input: cel, input id: input-1",
			wantData:  `{"input_id":"input-1","action":"request","params":{"url":"https://jenkins.internal"}}`,
		},
	}
	for inputType, tc := range tests {
		t.Run(inputType, func(t *testing.T) {
			action := &fleetapi.ActionApp{
				ActionID:   "action-1",
				ActionType: fleetapi.ActionTypeInputAction,
				InputType:  inputType,
				Data:       json.RawMessage(`{"input_id":"input-1","action":"request","params":{"url":"https://jenkins.internal"}}`),
			}
			ack := &MockAcker{}
			require.NoError(t, NewAppAction(log, coord, "agent-1").Handle(t.Context(), action, ack))
			require.Len(t, ack.Acked, 1)
			assert.Equal(t, tc.wantError, action.Error)
			assert.JSONEq(t, tc.wantData, string(action.Data))
			assert.NotEmpty(t, action.CompletedAt)
		})
	}
}
