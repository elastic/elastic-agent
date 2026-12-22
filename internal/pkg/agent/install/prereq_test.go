// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package install

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type noopDescriber struct{}

func (noopDescriber) Describe(string) {}

// A pre-existing user that does not exist must be reported by name, on every platform, before anything is changed.
func TestEnsureUserAndGroupMissingUser(t *testing.T) {
	_, err := EnsureUserAndGroup("no-such-user-for-elastic-agent-test", "no-such-group-for-elastic-agent-test", noopDescriber{}, false)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUserNotFound)
	assert.Contains(t, err.Error(), "no-such-user-for-elastic-agent-test")
}
