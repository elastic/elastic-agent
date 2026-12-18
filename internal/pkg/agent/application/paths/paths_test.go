// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package paths

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEqual(t *testing.T) {
	isWindows := runtime.GOOS == "windows"
	testCases := []struct {
		Name        string
		Expected    string
		Actual      string
		ShouldMatch bool
	}{
		{"different paths", "/var/path/a", "/var/path/b", false},
		{"strictly same paths", "/var/path/a", "/var/path/a", true},
		{"strictly same win paths", `C:\Program Files\Elastic\Agent`, `C:\Program Files\Elastic\Agent`, true},
		{"case insensitive win paths", `C:\Program Files\Elastic\Agent`, `c:\Program Files\Elastic\Agent`, isWindows},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			assert.Equal(t, tc.ShouldMatch, ArePathsEqual(tc.Expected, tc.Actual))
		})
	}
}

func TestHasPrefixUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skipping unix HasPrefix tests on Windows host")
	}
	tests := map[string]struct {
		path   string
		prefix string
		want   bool
	}{
		"simple true":     {path: "/a/b", prefix: "/a", want: true},
		"just root":       {path: "/", prefix: "/", want: true},
		"root one dir":    {path: "/a", prefix: "/", want: true},
		"simple false":    {path: "/a/b", prefix: "/c/d", want: false},
		"prefix too long": {path: "/a/b", prefix: "/a/b/c/d", want: false},
		"trailing slash":  {path: "/a/b/", prefix: "/a", want: true},
		"no path":         {path: "", prefix: "/a", want: false},
		"no prefix":       {path: "/a/b", prefix: "", want: false},
		"middle differ":   {path: "/a/b/c", prefix: "/a/d/c", want: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := HasPrefix(tc.path, tc.prefix)
			if got != tc.want {
				t.Fatalf("got %v, expected %v", got, tc.want)
			}
		})
	}
}

func TestHasPrefixWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Skipping windows HasPrefix tests on non Windows host")
	}
	tests := map[string]struct {
		path   string
		prefix string
		want   bool
	}{
		"simple true":      {path: "c:\\a\\b", prefix: "c:\\a", want: true},
		"just root":        {path: "c:\\", prefix: "c:\\", want: true},
		"root one dir":     {path: "c:\\a", prefix: "c:\\", want: true},
		"simple false":     {path: "c:\\a\\b", prefix: "c:\\c\\d", want: false},
		"prefix too long":  {path: "c:\\a\\b", prefix: "c:\\a\\b\\c\\d", want: false},
		"trailing slash":   {path: "c:\\a\\b\\", prefix: "c:\\a", want: true},
		"no path":          {path: "", prefix: "c:\\a", want: false},
		"no prefix":        {path: "c:\\a\\b", prefix: "", want: false},
		"case insensitive": {path: "C:\\A\\B", prefix: "c:\\a", want: true},
		"middle differ":    {path: "c:\\a\\b\\c", prefix: "c:\\a\\d\\c", want: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := HasPrefix(tc.path, tc.prefix)
			if got != tc.want {
				t.Fatalf("got %v, expected %v", got, tc.want)
			}
		})
	}
}

func TestResolveControlSocket(t *testing.T) {
	testCases := []struct {
		os                        string
		controlSocketSame         bool
		runningInstalled          bool
		controlSocketPathChangeTo string // in case of a change
	}{
		{"darwin", false, false, ""},
		{"darwin", true, false, ""},
		{"darwin", false, true, ""},
		{"darwin", true, true, ""},

		{"linux", false, false, ""},
		{"linux", true, false, ""},
		{"linux", false, true, ""},
		{"linux", true, true, ""},

		{"windows", false, false, ""},
		{"windows", true, false, ""},
		{"windows", false, true, ""},
		{"windows", true, true, WindowsControlSocketInstalledPath},
	}

	for i, tc := range testCases {
		if runtime.GOOS != tc.os {
			continue
		}
		t.Run(fmt.Sprintf("test case %d", i), func(t *testing.T) {
			prevControlSocketPath := controlSocketPath
			prevTopPath := topPath
			defer func() {
				// just to be sure
				controlSocketPath = prevControlSocketPath
				topPath = prevTopPath
			}()

			topPath = "/top"
			controlSocketPath = ControlSocketFromPath(tc.os, "/top")
			if !tc.controlSocketSame {
				controlSocketPath = "/custom/socket/path"
			}

			expecteSocketPath := controlSocketPath
			if tc.controlSocketPathChangeTo != "" {
				expecteSocketPath = tc.controlSocketPathChangeTo
			}

			ResolveControlSocket(tc.runningInstalled)

			require.Equal(t, expecteSocketPath, controlSocketPath)
		})

	}
}

func TestShellWrapperFmt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not install a shell wrapper")
	}
	installDir := t.TempDir()
	// A NUL byte ends each argument because an argument can contain any other character.
	fakeAgent := `#!/bin/sh
for arg in "$@"; do printf '%s\0' "$arg"; done
`
	err := os.WriteFile(filepath.Join(installDir, BinaryName), []byte(fakeAgent), 0o755)
	require.NoError(t, err)

	wrapperPath := filepath.Join(t.TempDir(), "wrapper")
	wrapper := strings.ReplaceAll(ShellWrapperFmt, "%s", installDir)
	err = os.WriteFile(wrapperPath, []byte(wrapper), 0o755)
	require.NoError(t, err)

	tests := []struct {
		name string
		args []string
	}{
		{
			name: "no arguments are passed as no arguments",
			args: nil,
		},
		{
			name: "simple arguments are passed unchanged",
			args: []string{"status", "--output", "json"},
		},
		{
			name: "a tag with a space stays one argument",
			args: []string{"enroll", "--tag", "web prod"},
		},
		{
			name: "several tags with spaces stay separate arguments",
			args: []string{"enroll", "--tag", "web prod", "--tag", "eu west"},
		},
		{
			name: "a value with several consecutive spaces is not collapsed",
			args: []string{"--tag", "a   b"},
		},
		{
			name: "a value with a tab and a newline is not split",
			args: []string{"--tag", "a\tb\nc"},
		},
		{
			name: "a header value with a space stays one argument",
			args: []string{"enroll", "--header", "Authorization=Bearer abc def"},
		},
		{
			name: "quotes inside a value are passed unchanged",
			args: []string{"--tag", `"web prod"`, "--tag", `'eu west'`},
		},
		{
			name: "glob characters are not expanded",
			args: []string{"--tag", "*", "--tag", "elastic-agen?", "--tag", "[e]lastic-agent"},
		},
		{
			name: "dollar signs are not expanded",
			args: []string{"--tag", "$HOME", "--tag", "$@"},
		},
		{
			name: "an empty argument at the end is kept for shell completion",
			args: []string{"__complete", "status", ""},
		},
		{
			name: "empty arguments in the middle are kept",
			args: []string{"enroll", "", "", "status"},
		},
		{
			name: "a value with only spaces is kept",
			args: []string{"enroll", " ", "status"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), wrapperPath, tt.args...) //nolint:gosec // the arguments are fixed test values
			// The working directory holds a file that the glob patterns match.
			cmd.Dir = installDir
			out, err := cmd.Output()
			require.NoError(t, err)

			var got []string
			if len(out) > 0 {
				got = strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
			}
			assert.Equal(t, tt.args, got)
		})
	}
}
