// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package coordinator

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testStartTimeout = time.Minute

// TestStartGateNilChannel checks that a gate without a channel never holds.
func TestStartGateNilChannel(t *testing.T) {
	g := newStartGate(nil, testStartTimeout)

	held := g.hold()
	assert.False(t, held)
	assert.False(t, g.isHeld())
	assert.Nil(t, g.timerC())
	assert.Nil(t, g.readyC())
}

// TestStartGateClosedChannel checks that a closed channel opens the gate without holding.
func TestStartGateClosedChannel(t *testing.T) {
	ready := make(chan struct{})
	close(ready)
	g := newStartGate(ready, testStartTimeout)

	held := g.hold()
	assert.False(t, held)
	assert.False(t, g.isHeld())
	assert.Nil(t, g.timerC())
	assert.Nil(t, g.readyC())

	held = g.hold()
	assert.False(t, held)
}

// TestStartGateHolds checks that an open channel holds and that the timer runs from the first hold.
func TestStartGateHolds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ready := make(chan struct{})
		g := newStartGate(ready, testStartTimeout)
		require.Nil(t, g.timerC())

		assert.True(t, g.hold())
		start := time.Now()
		assert.True(t, g.isHeld())
		assert.False(t, g.hasTimedOut())
		assert.Equal(t, (<-chan struct{})(ready), g.readyC())
		require.NotNil(t, g.timerC())

		time.Sleep(testStartTimeout - time.Second)
		assert.True(t, g.hold())

		<-g.timerC()
		assert.Equal(t, testStartTimeout, time.Since(start))
	})
}

// TestStartGateRelease checks that release opens the gate for good, stops the timer and reports whether it held.
func TestStartGateRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newStartGate(make(chan struct{}), testStartTimeout)
		g.hold()
		timer := g.timerC()

		assert.True(t, g.release())
		assert.False(t, g.isHeld())
		assert.Nil(t, g.timerC())
		assert.Nil(t, g.readyC())
		time.Sleep(2 * testStartTimeout)
		select {
		case <-timer:
			assert.Fail(t, "the timer fired after the release")
		default:
		}

		held := g.hold()
		assert.False(t, held)
		assert.False(t, g.release(), "a gate that does not hold reports no held components")
	})
}

// TestStartGateTimeout checks that a timeout marks the gate as timed out until the release.
func TestStartGateTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newStartGate(make(chan struct{}), testStartTimeout)
		g.hold()

		<-g.timerC()
		assert.False(t, g.handleTimeout())
		assert.True(t, g.hasTimedOut())
		assert.True(t, g.isHeld())
		assert.Nil(t, g.timerC())
		assert.NotNil(t, g.readyC())

		assert.True(t, g.release())
		assert.False(t, g.hasTimedOut())
	})
}

// TestStartGateTimeoutAndClose checks that a timeout releases the gate when the channel closed at the same time.
func TestStartGateTimeoutAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ready := make(chan struct{})
		g := newStartGate(ready, testStartTimeout)
		g.hold()

		<-g.timerC()
		close(ready)
		assert.True(t, g.handleTimeout())
		assert.False(t, g.hasTimedOut())
		assert.False(t, g.isHeld())
		assert.Nil(t, g.readyC())
	})
}
