// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package fleetapi

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActionPolicyChangeAckEvent(t *testing.T) {
	ts := time.Now().UTC()

	t.Run("no error acks as acknowledged", func(t *testing.T) {
		a := &ActionPolicyChange{ActionID: "p1", ActionType: ActionTypePolicyChange}
		event, err := a.AckEvent("agent-1", ts).AsGenericEvent()
		require.NoError(t, err)
		assert.Nil(t, event.Error, "a successful policy change must not carry an error")
	})

	t.Run("error is reported in the ack", func(t *testing.T) {
		a := &ActionPolicyChange{ActionID: "p1", ActionType: ActionTypePolicyChange, Err: errors.New("rejected")}
		event, err := a.AckEvent("agent-1", ts).AsGenericEvent()
		require.NoError(t, err)
		require.NotNil(t, event.Error, "a rejected policy change must carry the error so Fleet does not treat it as applied")
		assert.Equal(t, "rejected", *event.Error)
	})
}

func TestActionErrorAckEvents(t *testing.T) {
	ts := time.Now().UTC()

	// Action types that can be rejected by the uninstall gate or by their handler
	// must report the rejection in their ack, otherwise Fleet treats them as
	// successfully applied.
	cases := map[string]Action{
		"SETTINGS":        &ActionSettings{ActionID: "s1", ActionType: ActionTypeSettings, Err: errors.New("rejected")},
		"POLICY_REASSIGN": &ActionPolicyReassign{ActionID: "pr1", ActionType: ActionTypePolicyReassign, Err: errors.New("rejected")},
		"REVERT_UNENROLL": &ActionRevertUnenroll{ActionID: "ru1", ActionType: ActionTypeRevertUnenroll, Err: errors.New("rejected")},
	}
	for name, a := range cases {
		t.Run(name, func(t *testing.T) {
			event, err := a.AckEvent("agent-1", ts).AsGenericEvent()
			require.NoError(t, err)
			require.NotNil(t, event.Error, "a rejected action must carry the error")
			assert.Equal(t, "rejected", *event.Error)
		})
	}
}

func TestActionRevertUnenrollRetryPersistence(t *testing.T) {
	var _ RetryableAction = (*ActionRevertUnenroll)(nil)

	// A REVERT_UNENROLL queued for a retry is persisted with the action queue and
	// must keep its start time, retry attempt and target unenroll across a restart.
	start := time.Now().UTC().Truncate(time.Second)
	a := &ActionRevertUnenroll{ActionID: "r1", ActionType: ActionTypeRevertUnenroll, TargetUnenrollID: "ue1"}
	a.SetStartTime(start)
	a.SetRetryAttempt(2)

	data, err := json.Marshal([]Action{a})
	require.NoError(t, err)
	var decoded Actions
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Len(t, decoded, 1)

	got, ok := decoded[0].(*ActionRevertUnenroll)
	require.True(t, ok, "expected *ActionRevertUnenroll, got %T", decoded[0])
	gotStart, err := got.StartTime()
	require.NoError(t, err)
	assert.Equal(t, start, gotStart)
	assert.Equal(t, 2, got.RetryAttempt())
	assert.Equal(t, "ue1", got.TargetUnenrollID)
}

func TestActionSerialization(t *testing.T) {
	a := ActionApp{
		ActionID:   "1231232",
		ActionType: "APP_INPUT",
		InputType:  "osquery",
		Data:       []byte(`{ "foo": "bar" }`),
	}

	m, err := a.MarshalMap()
	if err != nil {
		t.Fatal(err)
	}

	diff := cmp.Diff(4, len(m))
	if diff != "" {
		t.Error(diff)
	}

	diff = cmp.Diff(a.ActionID, mapStringVal(m, "id"))
	if diff != "" {
		t.Error(diff)
	}

	diff = cmp.Diff(a.ActionType, mapStringVal(m, "type"))
	if diff != "" {
		t.Error(diff)
	}

	diff = cmp.Diff(a.InputType, mapStringVal(m, "input_type"))
	if diff != "" {
		t.Error(diff)
	}

	diff = cmp.Diff(a.Data, mapRawMessageVal(m, "data"))
	if diff != "" {
		t.Error(diff)
	}

	diff = cmp.Diff(a.StartedAt, mapStringVal(m, "started_at"))
	if diff != "" {
		t.Error(diff)
	}
	diff = cmp.Diff(a.CompletedAt, mapStringVal(m, "completed_at"))
	if diff != "" {
		t.Error(diff)
	}
	diff = cmp.Diff(a.Error, mapStringVal(m, "error"))
	if diff != "" {
		t.Error(diff)
	}
}

func mapStringVal(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func mapRawMessageVal(m map[string]interface{}, key string) json.RawMessage {
	if v, ok := m[key]; ok {
		if res, ok := v.(json.RawMessage); ok {
			return res
		}
	}
	return nil
}

func TestActionUpgradeDataMarshalJSON(t *testing.T) {
	data := ActionUpgradeData{
		Version:  "1.2.3",
		Sources:  []string{"https://primary.example.com", "https://secondary.example.com"},
		Retry:    1,
		Rollback: true,
	}

	encoded, err := json.Marshal(data)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, "https://primary.example.com", decoded["source_uri"])
	assert.Equal(t, []any{"https://primary.example.com", "https://secondary.example.com"}, decoded["sources"])
	assert.Equal(t, "1.2.3", decoded["version"])
	assert.Equal(t, float64(1), decoded["retry_attempt"])
	assert.Equal(t, true, decoded["rollback"])
}

func TestActionsUnmarshalJSON(t *testing.T) {
	t.Run("ActionUpgrade no start time", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UPGRADE","data":{"version":"1.2.3","sources":["http://example.com"]}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionUpgrade)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeUpgrade, action.ActionType)
		assert.Empty(t, action.ActionStartTime)
		assert.Empty(t, action.ActionExpiration)
		assert.Equal(t, "1.2.3", action.Data.Version)
		assert.Equal(t, []string{"http://example.com"}, action.Data.Sources)
		assert.Equal(t, 0, action.Data.Retry)
	})
	t.Run("ActionUpgrade converts legacy source URI", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UPGRADE","data":{"version":"1.2.3","source_uri":"https://example.com"}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.NoError(t, err)
		action, ok := (*a)[0].(*ActionUpgrade)
		require.True(t, ok, "unable to cast action to specific type")

		assert.Equal(t, []string{"https://example.com"}, action.Data.Sources)
	})
	t.Run("ActionUpgrade sources take precedence over legacy source URI", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UPGRADE","data":{"version":"1.2.3","sources":["https://primary.example.com"],"source_uri":"https://legacy.example.com"}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.NoError(t, err)
		action, ok := (*a)[0].(*ActionUpgrade)
		require.True(t, ok, "unable to cast action to specific type")

		assert.Equal(t, []string{"https://primary.example.com"}, action.Data.Sources)
	})
	t.Run("ActionUpgrade with start time", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UPGRADE","start_time":"2022-01-02T12:00:00Z","expiration":"2022-01-02T13:00:00Z","data":{"version":"1.2.3","sources":["http://example.com"]}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionUpgrade)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeUpgrade, action.ActionType)
		assert.Equal(t, "2022-01-02T12:00:00Z", action.ActionStartTime)
		assert.Equal(t, "2022-01-02T13:00:00Z", action.ActionExpiration)
		assert.Equal(t, "1.2.3", action.Data.Version)
		assert.Equal(t, []string{"http://example.com"}, action.Data.Sources)
		assert.Equal(t, 0, action.Data.Retry)
	})
	t.Run("ActionPolicyChange no start time", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"POLICY_CHANGE","data":{"policy":{"key":"value"}}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionPolicyChange)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypePolicyChange, action.ActionType)
		assert.NotNil(t, action.Data.Policy)
	})
	t.Run("ActionPolicyChange with start time", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"POLICY_CHANGE","start_time":"2022-01-02T12:00:00Z","expiration":"2022-01-02T13:00:00Z","data":{"policy":{"key":"value"}}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionPolicyChange)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypePolicyChange, action.ActionType)
		assert.NotNil(t, action.Data.Policy)
	})
	t.Run("ActionUpgrade with retry_attempt", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UPGRADE","data":{"version":"1.2.3","sources":["http://example.com"],"retry_attempt":1}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionUpgrade)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeUpgrade, action.ActionType)
		assert.Empty(t, action.ActionStartTime)
		assert.Empty(t, action.ActionExpiration)
		assert.Equal(t, "1.2.3", action.Data.Version)
		assert.Equal(t, []string{"http://example.com"}, action.Data.Sources)
		assert.Equal(t, 1, action.Data.Retry)
	})
	t.Run("ActionDiagnostics with no additional metrics", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"REQUEST_DIAGNOSTICS","data":{}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionDiagnostics)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeDiagnostics, action.ActionType)
		assert.Empty(t, action.Data.AdditionalMetrics)
	})
	t.Run("ActionDiagnostics with additional CPU metrics", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"REQUEST_DIAGNOSTICS","data":{"additional_metrics":["CPU"]}}]`)
		a := &Actions{}
		err := a.UnmarshalJSON(p)
		require.Nil(t, err)
		action, ok := (*a)[0].(*ActionDiagnostics)
		require.True(t, ok, "unable to cast action to specific type")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeDiagnostics, action.ActionType)
		require.Len(t, action.Data.AdditionalMetrics, 1)
		assert.Equal(t, "CPU", action.Data.AdditionalMetrics[0])
	})
}

func TestActionRestartUnmarshalJSON(t *testing.T) {
	t.Run("RESTART maps to ActionRestart", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"RESTART","start_time":"2022-01-02T12:00:00Z","expiration":"2022-01-02T13:00:00Z"}]`)
		a := &Actions{}
		require.NoError(t, a.UnmarshalJSON(p))

		action, ok := (*a)[0].(*ActionRestart)
		require.True(t, ok, "unable to cast action to ActionRestart")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeRestart, action.ActionType)
		assert.Equal(t, "2022-01-02T12:00:00Z", action.ActionStartTime)
		assert.Equal(t, "2022-01-02T13:00:00Z", action.ActionExpiration)

		st, err := action.StartTime()
		require.NoError(t, err)
		assert.Equal(t, "2022-01-02T12:00:00Z", st.Format(time.RFC3339))

		exp, err := action.Expiration()
		require.NoError(t, err)
		assert.Equal(t, "2022-01-02T13:00:00Z", exp.Format(time.RFC3339))
	})

	t.Run("RESTART without start time or expiration", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"RESTART"}]`)
		a := &Actions{}
		require.NoError(t, a.UnmarshalJSON(p))

		action, ok := (*a)[0].(*ActionRestart)
		require.True(t, ok, "unable to cast action to ActionRestart")

		_, err := action.StartTime()
		assert.ErrorIs(t, err, ErrNoStartTime)
		_, err = action.Expiration()
		assert.ErrorIs(t, err, ErrNoExpiration)
	})
}

func TestNewActionRestart(t *testing.T) {
	a := NewAction(ActionTypeRestart)
	_, ok := a.(*ActionRestart)
	assert.True(t, ok, "NewAction(RESTART) should return *ActionRestart")
}

func TestActionRestartMarshalMap(t *testing.T) {
	action := ActionRestart{
		ActionID:   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		ActionType: "RESTART",
		Signature: &Signed{
			Data:      "eyJAdGltZXN0YW1wIjoiMjAy",
			Signature: "MEQCIGxsrI742xKL6OSI",
		},
	}

	m, err := action.MarshalMap()
	require.NoError(t, err)

	diff := cmp.Diff(map[string]interface{}{
		"id":   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		"type": "RESTART",
		"signed": map[string]interface{}{
			"data":      "eyJAdGltZXN0YW1wIjoiMjAy",
			"signature": "MEQCIGxsrI742xKL6OSI",
		},
	}, m)
	if diff != "" {
		t.Fatal(diff)
	}
}

func TestActionUninstallUnmarshalJSON(t *testing.T) {
	t.Run("UNINSTALL maps to ActionUninstall", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UNINSTALL","start_time":"2022-01-02T12:00:00Z","expiration":"2022-01-02T13:00:00Z"}]`)
		a := &Actions{}
		require.NoError(t, a.UnmarshalJSON(p))

		action, ok := (*a)[0].(*ActionUninstall)
		require.True(t, ok, "unable to cast action to ActionUninstall")
		assert.Equal(t, "testid", action.ActionID)
		assert.Equal(t, ActionTypeUninstall, action.ActionType)
		assert.Equal(t, "2022-01-02T12:00:00Z", action.ActionStartTime)
		assert.Equal(t, "2022-01-02T13:00:00Z", action.ActionExpiration)

		st, err := action.StartTime()
		require.NoError(t, err)
		assert.Equal(t, "2022-01-02T12:00:00Z", st.Format(time.RFC3339))

		exp, err := action.Expiration()
		require.NoError(t, err)
		assert.Equal(t, "2022-01-02T13:00:00Z", exp.Format(time.RFC3339))
	})

	t.Run("UNINSTALL without start time or expiration", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UNINSTALL"}]`)
		a := &Actions{}
		require.NoError(t, a.UnmarshalJSON(p))

		action, ok := (*a)[0].(*ActionUninstall)
		require.True(t, ok, "unable to cast action to ActionUninstall")

		_, err := action.StartTime()
		assert.ErrorIs(t, err, ErrNoStartTime)
		_, err = action.Expiration()
		assert.ErrorIs(t, err, ErrNoExpiration)
	})

	t.Run("UNINSTALL ignores any data (no payload fields)", func(t *testing.T) {
		// The UNINSTALL action carries no data fields; a data attribute, if any,
		// is ignored. The action must still unmarshal cleanly.
		p := []byte(`[{"id":"testid","type":"UNINSTALL","data":{"ignored":"value"}}]`)
		a := &Actions{}
		require.NoError(t, a.UnmarshalJSON(p))

		_, ok := (*a)[0].(*ActionUninstall)
		require.True(t, ok, "unable to cast action to ActionUninstall")
	})

	t.Run("UNINSTALL carries the Fleet-provided start time", func(t *testing.T) {
		p := []byte(`[{"id":"testid","type":"UNINSTALL","start_time":"2022-01-02T12:00:00Z","expiration":"2022-01-02T13:00:00Z"}]`)
		a := &Actions{}
		require.NoError(t, a.UnmarshalJSON(p))

		action, ok := (*a)[0].(*ActionUninstall)
		require.True(t, ok, "unable to cast action to ActionUninstall")

		st, err := action.StartTime()
		require.NoError(t, err)
		assert.Equal(t, "2022-01-02T12:00:00Z", st.Format(time.RFC3339))
	})

}

func TestNewActionUninstall(t *testing.T) {
	a := NewAction(ActionTypeUninstall)
	_, ok := a.(*ActionUninstall)
	assert.True(t, ok, "NewAction(UNINSTALL) should return *ActionUninstall")
}

func TestActionUninstallMarshalMap(t *testing.T) {
	action := ActionUninstall{
		ActionID:   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		ActionType: "UNINSTALL",
		Signature: &Signed{
			Data:      "eyJAdGltZXN0YW1wIjoiMjAy",
			Signature: "MEQCIGxsrI742xKL6OSI",
		},
	}

	m, err := action.MarshalMap()
	require.NoError(t, err)

	diff := cmp.Diff(map[string]interface{}{
		"id":   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		"type": "UNINSTALL",
		"signed": map[string]interface{}{
			"data":      "eyJAdGltZXN0YW1wIjoiMjAy",
			"signature": "MEQCIGxsrI742xKL6OSI",
		},
	}, m)
	if diff != "" {
		t.Fatal(diff)
	}
}

func TestActionUnenrollMarshalMap(t *testing.T) {
	action := ActionUnenroll{
		ActionID:   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		ActionType: "UNENROLL",
		Signed: &Signed{
			Data:      "eyJAdGltZXN0YW1wIjoiMjAy",
			Signature: "MEQCIGxsrI742xKL6OSI",
		},
	}

	m, err := action.MarshalMap()
	if err != nil {
		t.Fatal(err)
	}

	diff := cmp.Diff(m, map[string]interface{}{
		"id":   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		"type": "UNENROLL",
		"signed": map[string]interface{}{
			"data":      "eyJAdGltZXN0YW1wIjoiMjAy",
			"signature": "MEQCIGxsrI742xKL6OSI",
		},
	})

	if diff != "" {
		t.Fatal(diff)
	}
}

func TestActionUpgradeMarshalMap(t *testing.T) {
	action := ActionUpgrade{
		ActionID:   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		ActionType: "UPGRADE",
		Signed: &Signed{
			Data:      "eyJAdGltZXN0YW1wIjoiMjAy",
			Signature: "MEQCIGxsrI742xKL6OSI",
		},
	}
	m, err := action.MarshalMap()
	if err != nil {
		t.Fatal(err)
	}

	diff := cmp.Diff(m, map[string]interface{}{
		"id":   "164a6819-5c58-40f7-a33c-821c98ab0a8c",
		"type": "UPGRADE",
		"signed": map[string]interface{}{
			"data":      "eyJAdGltZXN0YW1wIjoiMjAy",
			"signature": "MEQCIGxsrI742xKL6OSI",
		},
	})

	if diff != "" {
		t.Fatal(diff)
	}
}

func TestActionPolicyChangePolicyIDAndRevision(t *testing.T) {
	testcases := []struct {
		name       string
		action     *ActionPolicyChange
		wantID     string
		wantRevIdx int64
	}{
		{
			name: "id and int revision",
			action: &ActionPolicyChange{Data: ActionPolicyChangeData{Policy: map[string]interface{}{
				"id": "abc-123", "revision": int(7),
			}}},
			wantID: "abc-123", wantRevIdx: 7,
		},
		{
			name: "int64 revision",
			action: &ActionPolicyChange{Data: ActionPolicyChangeData{Policy: map[string]interface{}{
				"id": "abc-123", "revision": int64(7),
			}}},
			wantID: "abc-123", wantRevIdx: 7,
		},
		{
			name: "float64 revision (json unmarshal)",
			action: &ActionPolicyChange{Data: ActionPolicyChangeData{Policy: map[string]interface{}{
				"id": "abc-123", "revision": float64(7),
			}}},
			wantID: "abc-123", wantRevIdx: 7,
		},
		{
			name:   "missing keys return zero values",
			action: &ActionPolicyChange{Data: ActionPolicyChangeData{Policy: map[string]interface{}{}}},
		},
		{
			name: "wrong-typed values return zero values",
			action: &ActionPolicyChange{Data: ActionPolicyChangeData{Policy: map[string]interface{}{
				"id": 42, "revision": "7",
			}}},
		},
		{
			name: "nil action returns zero values",
		},
	}
	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantID, tc.action.PolicyID())
			assert.Equal(t, tc.wantRevIdx, tc.action.PolicyRevisionIDX())
		})
	}
}
