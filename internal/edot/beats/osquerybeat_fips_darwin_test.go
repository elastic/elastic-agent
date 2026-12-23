// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips && darwin

package beats

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func hasCommand(root *cobra.Command, name string) bool {
	for _, c := range root.Commands() {
		if c.Name() == name {
			return true
		}
	}
	return false
}

func TestAddCommands_has_no_osquerybeat_in_darwin_fips(t *testing.T) {
	root := &cobra.Command{}
	AddCommands(root)

	require.False(t, hasCommand(root, "osquerybeat"), "osquerybeat command must not be registered in darwin FIPS builds")
	require.True(t, hasCommand(root, "metricbeat"), "the other beats must still be registered")
}
