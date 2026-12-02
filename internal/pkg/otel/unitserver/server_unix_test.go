// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package unitserver

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
)

// testAddress returns an address for a test server: a Unix socket.
func testAddress(t *testing.T) string {
	return "unix://" + filepath.Join(t.TempDir(), "units.sock")
}

// dial connects to the test server at address.
func dial(ctx context.Context, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", strings.TrimPrefix(address, "unix://"))
}

// The socket is removed once the server stops. Named pipes on Windows have no
// file to remove.
func TestServerRemovesSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	log, _ := loggertest.New("unitserver")
	address := testAddress(t)
	s, err := New(log, address, &info.AgentInfo{}, 1024)
	require.NoError(t, err)
	require.NoError(t, s.Start(ctx))
	socket := strings.TrimPrefix(address, "unix://")
	_, err = os.Stat(socket)
	require.NoError(t, err)

	cancel()
	require.Eventually(t, func() bool {
		_, err := os.Stat(socket)
		return errors.Is(err, os.ErrNotExist)
	}, 10*time.Second, 10*time.Millisecond, "the socket should be removed once the server stops")
}
