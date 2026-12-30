// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	"github.com/elastic/elastic-agent/internal/pkg/agent/protection"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

const (
	defaultActionTimeout = time.Minute
	maxActionTimeout     = time.Hour

	// signedActionClockSkew is how far the clocks of Kibana and the agent may
	// differ before a signed action that is still valid is taken as expired.
	signedActionClockSkew = 5 * time.Minute
)

var (
	errActionTimeoutInvalid     = errors.New("action timeout is invalid")
	errNoSignatureValidationKey = errors.New("the policy has no signature validation key")
	errNonMatchingInputType     = errors.New("non-matching input type")
	errSignedActionExpired      = errors.New("signed action expired")
	errSignedActionNoExpiration = errors.New("signed action has no expiration")
)

// AppAction is a handler for application actions.
type AppAction struct {
	log     *logger.Logger
	coord   *coordinator.Coordinator
	agentID string
}

// NewAppAction creates a new AppAction handler.
func NewAppAction(log *logger.Logger, coord *coordinator.Coordinator, agentID string) *AppAction {
	return &AppAction{
		log:     log,
		coord:   coord,
		agentID: agentID,
	}
}

// Handle handles application action.
func (h *AppAction) Handle(ctx context.Context, a fleetapi.Action, acker acker.Acker) error {
	h.log.Debugf("handlerAppAction: action '%+v' received", a)
	action, ok := a.(*fleetapi.ActionApp)
	if !ok {
		return fmt.Errorf("invalid type, expected ActionApp and received %T", a)
	}

	if spec, _ := h.coord.InputSpec(action.InputType); spec.Spec.RequireSignedActions {
		data, err := verifySignedAppAction(action, h.coord.Protection().SignatureValidationKey, h.agentID, time.Now())
		if err != nil {
			h.log.Errorf("handlerAppAction: action %s for input %s failed signature verification: %v", action.ActionID, action.InputType, err)
			action.StartedAt = time.Now().UTC().Format(time.RFC3339Nano)
			action.CompletedAt = action.StartedAt
			action.Error = "action failed signature verification"
			h.restrictAckData(action)
			return acker.Ack(ctx, action)
		}
		// Only the signed copy is covered by the signature.
		action.Data = data
	}

	// Validate the actions of all other inputs
	// Disabled for 8.8.0 release in order to limit the surface
	// https://github.com/elastic/security-team/issues/6501
	//
	// h.log.Debugf("handlerAppAction: validate action '%+v', for agentID %s", a, h.agentID)
	// validated, err := protection.ValidateAction(*action, h.logLevelSetter.Protection().SignatureValidationKey, h.agentID)
	// if err != nil {
	// 	action.StartedAt = time.Now().UTC().Format(time.RFC3339Nano)
	// 	action.CompletedAt = action.StartedAt
	// 	h.log.Errorf("handlerAppAction: action '%+v' failed validation: %v", action, err) // error details are logged
	// 	action.Error = fmt.Sprintf("action failed validation: %s", action.InputType)      // generic error message for the action response
	// 	return acker.Ack(ctx, action)
	// }
	// action = &validated

	state := h.coord.State()
	inputID := actionInputID(action.Data)
	comp, unit, ok := findUnitForAction(state, action.InputType, inputID)
	if !ok {
		// If the matching action is not found ack the action with the error for action result document
		action.StartedAt = time.Now().UTC().Format(time.RFC3339Nano)
		action.CompletedAt = action.StartedAt
		action.Error = fmt.Sprintf("matching app is not found for action input: %s", action.InputType)
		if inputID != "" {
			action.Error = fmt.Sprintf("matching app is not found for action input: %s, input id: %s", action.InputType, inputID)
		}
		h.restrictAckData(action)
		return acker.Ack(ctx, action)
	}

	// Deserialize the action into map[string]interface{} for dispatching over to the apps
	params, err := action.MarshalMap()
	if err != nil {
		return err
	}

	start := time.Now().UTC()
	timeout := defaultActionTimeout
	if action.Timeout > 0 {
		timeout = time.Duration(action.Timeout) * time.Second
		if timeout > maxActionTimeout {
			h.log.Debugf("handlerAppAction: action '%v' timeout exceeds maximum allowed %v", action.InputType, maxActionTimeout)
			err = errActionTimeoutInvalid
		}
	}

	var res map[string]interface{}
	if err == nil {
		h.log.Debugf("handlerAppAction: action '%v' started with timeout: %v", action.ActionType, timeout)
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res, err = h.coord.PerformAction(ctx, comp, unit, action.InputType, params)
	}
	end := time.Now().UTC()

	startFormatted := start.Format(time.RFC3339Nano)
	endFormatted := end.Format(time.RFC3339Nano)
	h.log.Debugf("handlerAppAction: action '%v' finished, startFormatted: %v, endFormatted: %v, err: %v", action.InputType, startFormatted, endFormatted, err)
	if err != nil {
		action.StartedAt = startFormatted
		action.CompletedAt = endFormatted
		action.Error = err.Error()
	} else {
		action.StartedAt = readMapString(res, "started_at", startFormatted)
		action.CompletedAt = readMapString(res, "completed_at", endFormatted)
		action.Error = readMapString(res, "error", "")
		appendActionResponse(action, action.InputType, res)
	}

	h.restrictAckData(action)
	return acker.Ack(ctx, action)
}

// verifySignedAppAction checks that Kibana signed the action for this agent and
// input type and that it hasn't expired, and returns the signed action data.
// Unlike protection.VerifyActionSignature, it rejects the action if there is no
// key to verify it with.
func verifySignedAppAction(action *fleetapi.ActionApp, signatureValidationKey []byte, agentID string, now time.Time) (json.RawMessage, error) {
	if len(signatureValidationKey) == 0 {
		return nil, errNoSignatureValidationKey
	}
	verified, err := protection.VerifyActionSignature(action, signatureValidationKey, agentID)
	if err != nil {
		return nil, err
	}
	if verified.InputType != action.InputType {
		return nil, errNonMatchingInputType
	}
	// Without an expiration, a copy of the action could be sent again at any time.
	if verified.Expiration == "" {
		return nil, errSignedActionNoExpiration
	}
	expiration, err := time.Parse(time.RFC3339, verified.Expiration)
	if err != nil {
		return nil, fmt.Errorf("invalid expiration: %w", err)
	}
	if now.After(expiration.Add(signedActionClockSkew)) {
		return nil, errSignedActionExpired
	}
	return verified.Data, nil
}

// restrictAckData drops action data fields the input's spec does not allow in
// acks, so credentials sent to a component are not stored in Fleet action results.
func (h *AppAction) restrictAckData(action *fleetapi.ActionApp) {
	spec, _ := h.coord.InputSpec(action.InputType)
	if spec.Spec.AckActionData == nil {
		return
	}
	action.Data = filterActionData(action.Data, spec.Spec.AckActionData.Fields)
}

// filterActionData keeps only the listed top-level fields of data. Data that is
// not a JSON object is replaced entirely, since its contents can't be vetted.
func filterActionData(data json.RawMessage, fields []string) json.RawMessage {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return json.RawMessage("{}")
	}
	kept := make(map[string]json.RawMessage, len(fields))
	for _, f := range fields {
		if v, ok := all[f]; ok {
			kept[f] = v
		}
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return json.RawMessage("{}")
	}
	return out
}

var (
	none = struct{}{}

	// The set of action response fields are not included in the action_response property, because there are already set to top level fields
	excludeActionResponseFields = map[string]struct{}{
		"started_at":   none,
		"completed_at": none,
		"error":        none,
	}
)

// appendActionResponse appends the action response property with all the action response values excluding the ones specified in excludeActionResponseFields
//
//	"action_response": {
//		   "endpoint": {
//			   "acked": true
//		   }
//	 }
func appendActionResponse(action *fleetapi.ActionApp, inputType string, res map[string]interface{}) {
	if len(res) == 0 {
		return
	}

	m := make(map[string]interface{}, len(res))

	for k, v := range res {
		if _, ok := excludeActionResponseFields[k]; !ok {
			m[k] = v
		}
	}

	if len(m) > 0 {
		mt := make(map[string]interface{}, 1)
		mt[inputType] = m

		action.Response = mt
	}
}

func readMapString(m map[string]interface{}, key string, def string) string {
	if m == nil {
		return def
	}

	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return def
}

// actionInputID returns the policy input an action targets, if its data names one.
func actionInputID(data json.RawMessage) string {
	var target struct {
		InputID string `json:"input_id"`
	}
	_ = json.Unmarshal(data, &target)
	return target.InputID
}

// findUnitForAction returns the unit of inputType that runs the policy input
// inputID, or the first unit of inputType when inputID is empty. Input types
// such as cel run one unit per policy input, so the first match may belong to
// another integration.
func findUnitForAction(state coordinator.State, inputType string, inputID string) (component.Component, component.Unit, bool) {
	for _, comp := range state.Components {
		for _, unit := range comp.Component.Units {
			if unit.Type != client.UnitTypeInput || unit.Config == nil || unit.Config.Type != inputType {
				continue
			}
			if inputID == "" || unit.Config.Id == inputID {
				return comp.Component, unit, true
			}
		}
	}
	return component.Component{}, component.Unit{}, false
}
