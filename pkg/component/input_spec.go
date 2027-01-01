// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package component

import (
	"fmt"

	"github.com/elastic/elastic-agent/internal/pkg/eql"
)

// InputSpec is the specification for an input type.
type InputSpec struct {
	Name           string      `config:"name" yaml:"name"  validate:"required"`
	Aliases        []string    `config:"aliases,omitempty" yaml:"aliases,omitempty"`
	Description    string      `config:"description" yaml:"description" validate:"required"`
	Platforms      []string    `config:"platforms" yaml:"platforms" validate:"required,min=1"`
	Outputs        []string    `config:"outputs,omitempty" yaml:"outputs,omitempty"`
	ProxiedActions []string    `config:"proxied_actions,omitempty" yaml:"proxied_actions,omitempty"`
	Runtime        RuntimeSpec `config:"runtime,omitempty" yaml:"runtime,omitempty"`

	Command      *CommandSpec `config:"command,omitempty" yaml:"command,omitempty"`
	Service      *ServiceSpec `config:"service,omitempty" yaml:"service,omitempty"`
	IsolateUnits bool         `config:"isolate_units,omitempty" yaml:"isolate_units,omitempty"`
	// SingleReceiver causes all streams for this input to be merged into a single OTel receiver
	// instance rather than one receiver per stream. Required for inputs whose underlying process
	// (e.g. osqueryd) cannot tolerate multiple independently-launched receiver instances sharing
	// the same working directory.
	SingleReceiver bool `config:"single_receiver,omitempty" yaml:"single_receiver,omitempty"`
	// ControlProtocolUnits makes the OTel runtime send this input's units to its receiver over
	// the control protocol, as for a process, instead of through the collector config. Changing
	// the units then doesn't recreate the receiver. Requires SingleReceiver and a receiver that
	// supports it.
	ControlProtocolUnits bool `config:"control_protocol_units,omitempty" yaml:"control_protocol_units,omitempty"`
	// AckActionData limits the INPUT_ACTION data the agent echoes back in action acks.
	// When unset, the full action data is echoed.
	AckActionData *AckActionDataSpec `config:"ack_action_data,omitempty" yaml:"ack_action_data,omitempty"`
	// RequireSignedActions rejects an INPUT_ACTION for this input unless it has a valid, unexpired
	// signature from Kibana.
	RequireSignedActions bool `config:"require_signed_actions,omitempty" yaml:"require_signed_actions,omitempty"`
}

// AckActionDataSpec lists the top-level action data fields that are safe to
// store in Fleet action results. All other fields are dropped from the ack.
type AckActionDataSpec struct {
	Fields []string `config:"fields" yaml:"fields"`
}

// Validate ensures correctness of input specification.
func (s *InputSpec) Validate() error {
	if s.Command == nil && s.Service == nil {
		return fmt.Errorf("input '%s' must define either command or service", s.Name)
	}
	if s.ControlProtocolUnits && !s.SingleReceiver {
		return fmt.Errorf("input '%s' must set single_receiver to set control_protocol_units", s.Name)
	}
	for i, a := range s.Platforms {
		if !GlobalPlatforms.Exists(a) {
			return fmt.Errorf("input '%s' defines an unknown platform '%s'", s.Name, a)
		}
		for j, b := range s.Platforms {
			if i != j && a == b {
				return fmt.Errorf("input '%s' defines the platform '%s' more than once", s.Name, a)
			}
		}
	}
	if len(s.Outputs) == 0 {
		return fmt.Errorf("input '%s' must define at least one output", s.Name)
	}
	for i, a := range s.Outputs {
		for j, b := range s.Outputs {
			if i != j && a == b {
				return fmt.Errorf("input '%s' defines the output '%s' more than once", s.Name, a)
			}
		}
	}
	for idx, prevention := range s.Runtime.Preventions {
		_, err := eql.New(prevention.Condition)
		if err != nil {
			return fmt.Errorf("input '%s' defined 'runtime.preventions.%d.condition' failed to compile: %w", s.Name, idx, err)
		}
	}
	return nil
}
