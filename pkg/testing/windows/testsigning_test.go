// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package windows

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cryptossh "golang.org/x/crypto/ssh"

	"github.com/elastic/elastic-agent/pkg/testing/ssh"
)

const (
	bcdeditEnabled  = "Windows Boot Loader\n-------------------\nidentifier              {current}\ntestsigning             Yes\n"
	bcdeditDisabled = "Windows Boot Loader\n-------------------\nidentifier              {current}\nnx                      OptIn\n"
)

// fakeHost is a host that answers the commands of enableTestSigning. It restarts some polls after it is told to.
type fakeHost struct {
	// setErr is returned by "bcdedit /set".
	setErr error
	// enumOutput is what "bcdedit /enum" prints.
	enumOutput string
	// restartAfterReconnects is the number of reconnects that still reach the old boot after the restart command.
	// A negative value makes the host never restart.
	restartAfterReconnects int

	calls      []string
	restarting bool
	reconnects int
	boot       string
}

func newFakeHost() *fakeHost {
	return &fakeHost{enumOutput: bcdeditEnabled, boot: "2026-12-09T10:00:00.0000000Z"}
}

func (h *fakeHost) Exec(_ context.Context, cmd string, args []string, _ io.Reader) ([]byte, []byte, error) {
	call := strings.Join(append([]string{cmd}, args...), " ")
	h.calls = append(h.calls, call)
	switch {
	case strings.HasPrefix(call, "bcdedit /set testsigning on"):
		if h.setErr != nil {
			return []byte("The value is protected by Secure Boot policy and cannot be modified or deleted."), nil, h.setErr
		}
		return []byte("The operation completed successfully."), nil, nil
	case strings.HasPrefix(call, "bcdedit /enum"):
		return []byte(h.enumOutput), nil, nil
	case strings.HasPrefix(call, "shutdown /r"):
		h.restarting = true
		return nil, nil, nil
	case strings.HasPrefix(call, "choco --version"):
		return []byte("2.4.0\r\n"), nil, nil
	}
	return nil, nil, fmt.Errorf("unexpected command: %s", call)
}

func (h *fakeHost) ExecWithRetry(_ context.Context, cmd string, args []string, _ time.Duration) ([]byte, []byte, error) {
	call := strings.Join(append([]string{cmd}, args...), " ")
	h.calls = append(h.calls, "retry:"+call)
	switch {
	case strings.Contains(call, "LastBootUpTime"):
		return []byte(h.boot + "\r\n"), nil, nil
	case strings.HasPrefix(call, "choco install"), strings.HasPrefix(call, "curl"), strings.Contains(call, "msiexec.exe"):
		return nil, nil, nil
	}
	return nil, nil, fmt.Errorf("unexpected command: %s", call)
}

func (h *fakeHost) ReconnectWithTimeout(ctx context.Context, _ time.Duration) error {
	return h.Reconnect(ctx)
}

func (h *fakeHost) Reconnect(_ context.Context) error {
	h.calls = append(h.calls, "reconnect")
	h.reconnects++
	if h.restarting && h.restartAfterReconnects >= 0 && h.reconnects > h.restartAfterReconnects {
		h.boot = "2026-12-09T10:05:00.0000000Z"
		h.restarting = false
	}
	return nil
}

func (h *fakeHost) Connect(context.Context) error { return nil }

func (h *fakeHost) ConnectWithTimeout(context.Context, time.Duration) error { return nil }

func (h *fakeHost) Close() error { return nil }

func (h *fakeHost) NewSession() (*cryptossh.Session, error) { return nil, errors.New("not supported") }

func (h *fakeHost) Copy(string, string) error { return errors.New("not supported") }

func (h *fakeHost) GetFileContents(context.Context, string, ...ssh.FileContentsOpt) ([]byte, error) {
	return nil, errors.New("not supported")
}

func (h *fakeHost) GetFileContentsOutput(context.Context, string, io.Writer, ...ssh.FileContentsOpt) error {
	return errors.New("not supported")
}

type testLogger struct{ t *testing.T }

func (l testLogger) Logf(format string, args ...any) { l.t.Logf(format, args...) }

// fastTimings makes the waits of enableTestSigning short for the duration of the test.
func fastTimings(t *testing.T, restartTimeout time.Duration) {
	t.Helper()
	previous := [4]time.Duration{testSigningCommandTimeout, testSigningRestartTimeout, testSigningReconnectTimeout, testSigningPollInterval}
	testSigningCommandTimeout = 5 * time.Second
	testSigningRestartTimeout = restartTimeout
	testSigningReconnectTimeout = time.Second
	testSigningPollInterval = time.Millisecond
	t.Cleanup(func() {
		testSigningCommandTimeout, testSigningRestartTimeout, testSigningReconnectTimeout, testSigningPollInterval =
			previous[0], previous[1], previous[2], previous[3]
	})
}

func indexOfCall(calls []string, prefix string) int {
	for i, call := range calls {
		if strings.HasPrefix(call, prefix) {
			return i
		}
	}
	return -1
}

func TestEnableTestSigning(t *testing.T) {
	t.Run("turns on test signing and restarts the host", func(t *testing.T) {
		fastTimings(t, 5*time.Second)
		host := newFakeHost()

		require.NoError(t, enableTestSigning(t.Context(), host, testLogger{t}))

		set := indexOfCall(host.calls, "bcdedit /set testsigning on")
		shutdown := indexOfCall(host.calls, "shutdown /r")
		require.GreaterOrEqual(t, set, 0, "test signing was not turned on: %v", host.calls)
		require.GreaterOrEqual(t, shutdown, 0, "the host was not restarted: %v", host.calls)
		assert.Less(t, set, shutdown, "the host must restart after test signing is turned on")
		assert.Positive(t, host.reconnects, "the host was not reconnected to after the restart")
		assert.Equal(t, "2026-12-09T10:05:00.0000000Z", host.boot, "the host did not restart")
		assert.Greater(t, strings.Count(strings.Join(host.calls, "\n"), "bcdedit /enum"), 1,
			"test signing must be checked before and after the restart")
	})

	t.Run("waits while the host is still on the same boot", func(t *testing.T) {
		fastTimings(t, 5*time.Second)
		host := newFakeHost()
		host.restartAfterReconnects = 3

		require.NoError(t, enableTestSigning(t.Context(), host, testLogger{t}))

		assert.Equal(t, 4, host.reconnects, "the host must be polled until it is a different boot")
	})

	t.Run("always restarts, even if test signing is already configured", func(t *testing.T) {
		fastTimings(t, 5*time.Second)
		host := newFakeHost()
		host.enumOutput = bcdeditEnabled

		require.NoError(t, enableTestSigning(t.Context(), host, testLogger{t}))

		assert.GreaterOrEqual(t, indexOfCall(host.calls, "shutdown /r"), 0)
	})

	t.Run("fails without restarting when bcdedit refuses the change", func(t *testing.T) {
		fastTimings(t, 5*time.Second)
		host := newFakeHost()
		host.setErr = errors.New("exit status 1")

		err := enableTestSigning(t.Context(), host, testLogger{t})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "Secure Boot", "the output of bcdedit must be in the error")
		assert.Equal(t, -1, indexOfCall(host.calls, "shutdown"), "the host must not restart")
	})

	t.Run("fails without restarting when test signing is not in the boot configuration", func(t *testing.T) {
		fastTimings(t, 5*time.Second)
		host := newFakeHost()
		host.enumOutput = bcdeditDisabled

		err := enableTestSigning(t.Context(), host, testLogger{t})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not have test signing enabled")
		assert.Equal(t, -1, indexOfCall(host.calls, "shutdown"), "the host must not restart")
	})

	t.Run("fails when the host does not restart", func(t *testing.T) {
		fastTimings(t, 100*time.Millisecond)
		host := newFakeHost()
		host.restartAfterReconnects = -1

		err := enableTestSigning(t.Context(), host, testLogger{t})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "did not restart")
	})
}

// Test signing restarts the host, so it must be the last thing that Prepare does: everything else is installed
// before it, and nothing is run after the host restarted but the check that it is on.
func TestPrepareEnablesTestSigningLast(t *testing.T) {
	fastTimings(t, 5*time.Second)
	host := newFakeHost()

	require.NoError(t, WindowsRunner{}.Prepare(t.Context(), host, testLogger{t}, "amd64", "1.25.0"))

	chocoCurl := indexOfCall(host.calls, "retry:choco install -y curl")
	chocoMake := indexOfCall(host.calls, "retry:choco install -y make")
	downloadGo := indexOfCall(host.calls, "retry:curl")
	installGo := -1
	for i, call := range host.calls {
		if strings.Contains(call, "msiexec.exe") {
			installGo = i
		}
	}
	testSigning := indexOfCall(host.calls, "bcdedit /set testsigning on")
	shutdown := indexOfCall(host.calls, "shutdown /r")

	for name, index := range map[string]int{
		"install curl": chocoCurl, "install make": chocoMake, "download go": downloadGo, "install go": installGo,
		"turn on test signing": testSigning, "restart": shutdown,
	} {
		require.GreaterOrEqualf(t, index, 0, "%s did not happen: %v", name, host.calls)
	}
	assert.Less(t, installGo, testSigning, "test signing must not be turned on until go is installed")
	assert.Less(t, chocoCurl, testSigning, "test signing must not be turned on until curl is installed")
	assert.Less(t, chocoMake, testSigning, "test signing must not be turned on until make is installed")
	assert.Less(t, testSigning, shutdown)

	// After the restart the only commands are the checks of test signing.
	for _, call := range host.calls[shutdown+1:] {
		assert.True(t, call == "reconnect" || strings.Contains(call, "LastBootUpTime") || strings.HasPrefix(call, "bcdedit /enum"),
			"unexpected command after the restart: %s", call)
	}
}
