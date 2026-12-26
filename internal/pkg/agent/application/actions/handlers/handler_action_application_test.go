// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent-client/v7/pkg/proto"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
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
