// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package coordinator

import "time"

// startGate holds the start of components until a channel closes. It reports a timeout when the wait takes too long.
// The zero value never holds. It is not safe for concurrent access.
type startGate struct {
	// ready closes when components may start. It is nil when the gate is open for good.
	ready <-chan struct{}
	// timeout is the longest wait before the gate reports a failure.
	timeout time.Duration
	// held is true while startup is held.
	held bool
	// timer measures the wait from the first hold. It is nil when no wait is measured.
	timer *time.Timer
	// timedOut is true when the timeout fired and the gate is not open.
	timedOut bool
}

func newStartGate(ready <-chan struct{}, timeout time.Duration) startGate {
	return startGate{ready: ready, timeout: timeout}
}

// hold reports whether components must wait. The first hold starts the timer. A closed channel opens the gate.
func (g *startGate) hold() bool {
	if g.ready == nil {
		// No channel, or the gate is open for good.
		return false
	}
	select {
	case <-g.ready:
		// The channel closed, so the gate opens.
		g.release()
		return false
	default:
	}
	if g.held {
		// Components already wait.
		return true
	}
	// The first hold starts the timer.
	g.held = true
	g.timer = time.NewTimer(g.timeout)
	return true
}

// release opens the gate for good and reports whether components were held.
func (g *startGate) release() bool {
	held := g.held
	g.ready = nil
	g.held = false
	g.timedOut = false
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	return held
}

// handleTimeout marks the gate as timed out. If the channel is closed, it opens the gate instead. It reports whether it
// released held components.
func (g *startGate) handleTimeout() bool {
	g.timer = nil
	select {
	case <-g.ready:
		// Readiness takes priority over the timeout.
		return g.release()
	default:
	}
	g.timedOut = true
	return false
}

// readyC is the channel that opens the gate. It is nil when the gate is open.
func (g *startGate) readyC() <-chan struct{} {
	return g.ready
}

// timerC is the channel of the timer. It is nil when no timer runs.
func (g *startGate) timerC() <-chan time.Time {
	if g.timer == nil {
		return nil
	}
	return g.timer.C
}

// isHeld reports whether components wait. It changes nothing.
func (g *startGate) isHeld() bool {
	return g.held
}

// hasTimedOut reports an unresolved start timeout.
func (g *startGate) hasTimedOut() bool {
	return g.timedOut
}
