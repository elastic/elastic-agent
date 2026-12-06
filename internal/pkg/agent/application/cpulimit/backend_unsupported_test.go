// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUnsupportedBackend checks that every method returns an UnsupportedError with a reason.
func TestUnsupportedBackend(t *testing.T) {
	b := NewUnsupportedBackend()
	ctx := t.Context()

	_, cpusErr := b.LogicalCPUs(ctx)
	_, inspectErr := b.Inspect(ctx)
	for _, err := range []error{cpusErr, inspectErr, b.Apply(ctx, 1), b.Remove(ctx)} {
		var unsupported *UnsupportedError
		require.True(t, errors.As(err, &unsupported))
		require.NotEmpty(t, unsupported.Reason)
	}
}

// blockingUnsupportedBackend is the unsupported Backend with a LogicalCPUs call that waits for release.
type blockingUnsupportedBackend struct {
	Backend
	release chan struct{}
	removes atomic.Int32
}

func (b *blockingUnsupportedBackend) LogicalCPUs(ctx context.Context) (int, error) {
	<-b.release
	return b.Backend.LogicalCPUs(ctx)
}

func (b *blockingUnsupportedBackend) Remove(ctx context.Context) error {
	b.removes.Add(1)
	return b.Backend.Remove(ctx)
}

// TestUnsupportedBackendCapOffDuringPass checks that a cap turned off during its first pass never degrades the state.
func TestUnsupportedBackendCapOffDuringPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := &blockingUnsupportedBackend{Backend: NewUnsupportedBackend(), release: make(chan struct{})}
		c, stop := start(t, b)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		c.Set(capOff)
		close(b.release)
		synctest.Wait()
		assert.Equal(t, disabled, c.Snapshot())

		stop()
		assert.Zero(t, b.removes.Load())
		assert.Equal(t, disabled, c.Snapshot())
	})
}
