// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build windows

package unitserver

import (
	"context"
	"net"
	"testing"

	"github.com/gofrs/uuid/v5"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent-libs/api/npipe"
)

// testAddress returns an address for a test server: a named pipe with a unique
// name.
func testAddress(t *testing.T) string {
	id, err := uuid.NewV4()
	require.NoError(t, err)
	return "npipe:///elastic-agent-unitserver-test-" + id.String()
}

// dial connects to the test server at address.
func dial(ctx context.Context, address string) (net.Conn, error) {
	return npipe.DialContext(npipe.TransformString(address))(ctx, "", "")
}
