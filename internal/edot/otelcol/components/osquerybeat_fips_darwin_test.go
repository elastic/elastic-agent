// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips && darwin

package components

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
)

func TestDefault_has_no_osquerybeat_receiver_in_darwin_fips(t *testing.T) {
	factories, err := Default()()
	require.NoError(t, err, "building the default factories")

	_, ok := factories.Receivers[component.MustNewType("osquerybeatreceiver")]
	require.False(t, ok, "osquerybeatreceiver must not be registered in darwin FIPS builds")
}
