// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package unitserver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/elastic/elastic-agent-client/v7/pkg/client"
	"github.com/elastic/elastic-agent/pkg/component"
	"github.com/elastic/elastic-agent/pkg/component/runtime"
)

// defaultCheckinPeriod is how often receivers must check in if their spec
// doesn't say: the default for beat processes.
var defaultCheckinPeriod = func() time.Duration {
	var timeouts component.CommandTimeoutSpec
	timeouts.InitDefaults()
	return timeouts.Checkin
}()

// StatusChanged returns a channel that receives when ApplyStatus changes what it
// applies to component states. That happens at most once per check-in period.
func (s *Server) StatusChanged() <-chan struct{} {
	return s.statusChanged
}

// ApplyStatus updates the component states reported by the collector with what
// the server knows about their receivers, which their collector status can't
// show. As the runtime manager does for beat processes:
//   - a unit whose config has an error isn't delivered, and fails with the error;
//   - a component whose receiver missed a check-in is degraded, and one whose
//     receiver missed runtime.MaxCheckinMisses check-ins fails, with all its
//     units.
//
// States of other components are left as they are.
func (s *Server) ApplyStatus(states []runtime.ComponentComponentState) {
	s.mx.Lock()
	defer s.mx.Unlock()
	for i, state := range states {
		cu, ok := s.components[state.Component.ID]
		if !ok {
			continue
		}
		state.State = unitErrorsState(state)
		if cu.missedCheckins > 0 {
			state.State = missedCheckinsState(state, cu.missedCheckins, s.reportedStartErr)
		}
		states[i] = state
	}
}

// unitErrorsState fails the units whose config has an error, with the error as
// the message, as the runtime manager does regardless of what the beat reports.
func unitErrorsState(compState runtime.ComponentComponentState) runtime.ComponentState {
	state := compState.State
	copied := false
	for _, unit := range compState.Component.Units {
		if unit.Err == nil {
			continue
		}
		if !copied {
			// the caller's map may be shared
			state.Units = maps.Clone(state.Units)
			if state.Units == nil {
				state.Units = make(map[runtime.ComponentUnitKey]runtime.ComponentUnitState)
			}
			copied = true
		}
		key := runtime.ComponentUnitKey{UnitID: unit.ID, UnitType: unit.Type}
		state.Units[key] = runtime.ComponentUnitState{State: client.UnitStateFailed, Message: unit.Err.Error()}
	}
	return state
}

func missedCheckinsState(compState runtime.ComponentComponentState, missed int, startErr error) runtime.ComponentState {
	state := compState.State
	if state.State == client.UnitStateStopping || state.State == client.UnitStateStopped {
		return state
	}

	checkins := "1 check-in"
	if missed > 1 {
		checkins = fmt.Sprintf("%d check-ins", missed)
	}
	reason := ""
	if startErr != nil {
		reason = fmt.Sprintf(", as the agent failed to start serving its units: %v", startErr)
	}

	if missed < runtime.MaxCheckinMisses {
		// As for beat processes, only the component is degraded, as its units may
		// still be running.
		if state.State == client.UnitStateStarting || state.State == client.UnitStateConfiguring || state.State == client.UnitStateHealthy {
			state.State = client.UnitStateDegraded
			state.Message = fmt.Sprintf("Degraded: the receiver missed %s%s", checkins, reason)
		}
		return state
	}

	// The receiver doesn't get unit changes, so none of its units is known to
	// be running as expected. A failure that is already reported is kept, as
	// it's more specific, and may be why the receiver doesn't check in: for
	// example the collector failing to start, or a unit's config error, which
	// the runtime manager keeps too.
	message := fmt.Sprintf("Failed: the receiver missed %s%s", checkins, reason)
	if state.State != client.UnitStateFailed {
		state.State = client.UnitStateFailed
		state.Message = message
	}
	units := make(map[runtime.ComponentUnitKey]runtime.ComponentUnitState, len(compState.Component.Units))
	for _, unit := range compState.Component.Units {
		key := runtime.ComponentUnitKey{UnitID: unit.ID, UnitType: unit.Type}
		if existing, ok := state.Units[key]; ok && existing.State == client.UnitStateFailed {
			units[key] = existing
			continue
		}
		units[key] = runtime.ComponentUnitState{State: client.UnitStateFailed, Message: message}
	}
	state.Units = units
	return state
}

// checkReceivers runs once per check-in period until ctx is done, using the
// shortest period of the components. As the runtime manager does for beat
// processes, it restarts the server if it isn't serving, and updates the missed
// check-ins of the receivers.
func (s *Server) checkReceivers(ctx context.Context) {
	t := time.NewTimer(s.shortestCheckinPeriod())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			t.Reset(s.shortestCheckinPeriod())
		}

		s.mx.Lock()
		serving := s.serving
		s.mx.Unlock()
		if !serving {
			if err := s.serve(ctx); err != nil {
				s.logger.Errorf("Failed to start the unit server, will retry: %v", err)
			}
		}

		if s.updateStatus() {
			s.notifyStatusChanged()
		}
	}
}

// notifyStatusChanged signals that ApplyStatus changed what it applies.
func (s *Server) notifyStatusChanged() {
	select {
	case s.statusChanged <- struct{}{}:
	default:
		// a change is already pending
	}
}

// updateStatus updates the missed check-ins of each receiver, and the start
// error, which ApplyStatus reports, and returns whether any of them changed.
func (s *Server) updateStatus() bool {
	s.mx.Lock()
	defer s.mx.Unlock()
	changed := false
	now := time.Now()
	for _, cu := range s.components {
		last := cu.lastCheckin
		if last.IsZero() {
			last = cu.added
		}
		missed := min(int(now.Sub(last)/cu.checkinPeriod), runtime.MaxCheckinMisses)
		if missed != cu.missedCheckins {
			cu.missedCheckins = missed
			changed = true
		}
	}
	if !sameError(s.startErr, s.reportedStartErr) {
		s.reportedStartErr = s.startErr
		changed = true
	}
	return changed
}

// shortestCheckinPeriod returns the shortest check-in period of the components,
// or the default if there are none.
func (s *Server) shortestCheckinPeriod() time.Duration {
	s.mx.Lock()
	defer s.mx.Unlock()
	period := s.checkinPeriodOverride
	if period == 0 {
		period = defaultCheckinPeriod
	}
	for _, cu := range s.components {
		period = min(period, cu.checkinPeriod)
	}
	return period
}

func sameError(a, b error) bool {
	if a == nil || b == nil {
		return errors.Is(a, b)
	}
	return a.Error() == b.Error()
}
