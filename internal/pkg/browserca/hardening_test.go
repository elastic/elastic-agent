// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package browserca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRejectedCAInputsPreserveTrust(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink to fifo", "oversized file", "total size", "too many entries"} {
		t.Run(kind, func(t *testing.T) {
			m, fake, dir, _ := setup(t)
			write(t, dir, "ca.pem", newCA(t, "original"))
			require.NoError(t, m.reconcile(t.Context()))
			before := fake.nicknames()
			switch kind {
			case "fifo", "symlink to fifo":
				fifo := filepath.Join(t.TempDir(), "fifo")
				require.NoError(t, syscall.Mkfifo(fifo, 0o600))
				if kind == "symlink to fifo" {
					link := filepath.Join(dir, "bad.pem")
					require.NoError(t, os.Symlink(fifo, link))
				} else {
					m.paths = []string{fifo}
				}
			case "oversized file":
				write(t, dir, "large.pem", strings.Repeat("x", maxCAFileBytes+1))
			case "total size":
				for _, name := range []string{"a.pem", "b.pem", "c.pem", "d.pem"} {
					write(t, dir, name, strings.Repeat("x", maxCAFileBytes))
				}
			case "too many entries":
				for i := range maxDirectoryEntries {
					f, err := os.CreateTemp(dir, "unrelated-*")
					require.NoError(t, err, "entry %d", i)
					require.NoError(t, f.Close())
				}
			}
			require.Error(t, m.reconcile(t.Context()))
			assert.Equal(t, before, fake.nicknames(), "rejected input must not change existing trust")
		})
	}
}

func TestReadCAFileChecksOpenedDescriptorAndLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	_, err := readCAFile(path, maxCAFileBytes)
	require.ErrorContains(t, err, "not a regular file")
	_, err = readDirectory(path, maxDirectoryEntries)
	require.Error(t, err, "a directory replaced by a FIFO must also fail without blocking")
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.WriteFile(path, []byte("1234"), 0o600))
	data, err := readCAFile(path, 4)
	require.NoError(t, err)
	assert.Equal(t, "1234", string(data))
	_, err = readCAFile(path, 3)
	require.ErrorContains(t, err, "byte limit")
}

func TestFailedImportPreservesOldTrust(t *testing.T) {
	m, fake, dir, _ := setup(t)
	write(t, dir, "ca.pem", newCA(t, "old"))
	require.NoError(t, m.reconcile(t.Context()))
	before := fake.nicknames()
	write(t, dir, "ca.pem", newCA(t, "new"))
	fake.fail = func(op string, _ []string) error {
		if op == "-A" {
			return context.DeadlineExceeded
		}
		return nil
	}
	require.ErrorIs(t, m.reconcile(t.Context()), context.DeadlineExceeded)
	assert.Equal(t, before, fake.nicknames())
	fake.fail = nil
	require.NoError(t, m.reconcile(t.Context()))
	assert.NotEqual(t, before, fake.nicknames())
}

func TestExecRunnerCommandTimeout(t *testing.T) {
	started := time.Now()
	_, err := execRunner("/bin/sh", nil)(t.Context(), nil, "-c", "exec sleep 60")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(started), commandTimeout+2*time.Second)
}

func TestStartBoundsStartupWait(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(browserUserEnv, "")
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "certutil"), []byte("#!/bin/sh\nexec /bin/sleep 60\n"), 0o700))
	t.Setenv("PATH", bin)
	dir := t.TempDir()
	write(t, dir, "ca.pem", newCA(t, "ca"))
	cfg := Config{CertificateAuthorities: []string{dir}}
	cfg.CertificateReload.Enabled = new(bool)
	log := &testLog{}
	started := time.Now()
	assert.Empty(t, start(t.Context(), log, cfg, 50*time.Millisecond))
	assert.Less(t, time.Since(started), time.Second)
	assert.Equal(t, home, os.Getenv("HOME"))
	require.Eventually(t, func() bool { return log.has("custom CA certificates not imported") }, 2*time.Second, 10*time.Millisecond)
}

// os.Root follows symlinks that stay inside it, so a link planted by the browser
// user could hand any file below its home to that user.
func TestChownDatabasePathRejectsSymlinksInsideHome(t *testing.T) {
	self := &owner{uid: uint32(os.Getuid()), gid: uint32(os.Getgid())} //nolint:gosec // process IDs fit uint32
	db := filepath.Join(".pki", "nssdb")
	for name, tc := range map[string]struct {
		link, target, path string
		directory          bool
	}{
		"database file":      {link: filepath.Join(db, "key4.db"), target: "../../secret", path: filepath.Join(db, "key4.db")},
		"database directory": {link: db, target: "../other", path: db, directory: true},
		"parent of the file": {link: db, target: "../other", path: filepath.Join(db, "key4.db")},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			write(t, home, "secret", "secret")
			require.NoError(t, os.MkdirAll(filepath.Join(home, "other"), 0o700))
			write(t, filepath.Join(home, "other"), "key4.db", "other")
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(home, tc.link)), 0o700))
			require.NoError(t, os.Symlink(tc.target, filepath.Join(home, tc.link)))
			root, err := os.OpenRoot(home)
			require.NoError(t, err)
			defer root.Close()
			assert.Error(t, chownDatabasePath(root, tc.path, self, tc.directory))
		})
	}
}
