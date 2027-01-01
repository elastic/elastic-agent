// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/internal/pkg/cli"
)

const (
	line1 = "first"
	line2 = "second"
	line3 = "third"
	file  = "elastic-agent-20230530.ndjson"
	file1 = "elastic-agent-20230530-1.ndjson"
	file2 = "elastic-agent-20230530-2.ndjson"
	file3 = "elastic-agent-20230530-3.ndjson"
)

type testFile struct {
	name    string
	content string
}

// just wraps the whole line in exclamation marks
func exclamationModifier(msg []byte) []byte {
	if len(msg) == 0 {
		return msg
	}
	newMsg := make([]byte, len(msg)+2)
	newMsg[0] = '!'
	copy(newMsg[1:len(newMsg)-1], msg)
	newMsg[len(newMsg)-1] = '!'
	return newMsg
}

func TestGetLogFilenames(t *testing.T) {
	t.Run("returns the correct sorted filelist", func(t *testing.T) {
		dir := t.TempDir()

		createFileEmpty(t, dir, file2)
		createFileEmpty(t, dir, file)
		createFileEmpty(t, dir, file1)
		createFileEmpty(t, dir, file3)

		names, err := getLogFilenames(dir)
		require.NoError(t, err)
		expected := []string{
			filepath.Join(dir, file),
			filepath.Join(dir, file1),
			filepath.Join(dir, file2),
			filepath.Join(dir, file3),
		}
		require.Equal(t, expected, names)
	})

	t.Run("returns the correct sorted filelist for multi-day logs", func(t *testing.T) {
		dir := t.TempDir()

		prevDayFile := "elastic-agent-20230529.ndjson"
		prevDayFile1 := "elastic-agent-20230529-1.ndjson"
		prevDayFile2 := "elastic-agent-20230529-2.ndjson"
		prevDayFile3 := "elastic-agent-20230529-3.ndjson"

		createFileEmpty(t, dir, file2)
		createFileEmpty(t, dir, file)
		createFileEmpty(t, dir, prevDayFile1)
		createFileEmpty(t, dir, file1)
		createFileEmpty(t, dir, prevDayFile)
		createFileEmpty(t, dir, prevDayFile2)
		createFileEmpty(t, dir, file3)
		createFileEmpty(t, dir, prevDayFile3)

		names, err := getLogFilenames(dir)
		require.NoError(t, err)
		expected := []string{
			filepath.Join(dir, prevDayFile),
			filepath.Join(dir, prevDayFile1),
			filepath.Join(dir, prevDayFile2),
			filepath.Join(dir, prevDayFile3),
			filepath.Join(dir, file),
			filepath.Join(dir, file1),
			filepath.Join(dir, file2),
			filepath.Join(dir, file3),
		}
		require.Equal(t, expected, names)
	})

	t.Run("does not return directory entries", func(t *testing.T) {
		dir := t.TempDir()
		err := os.Mkdir(filepath.Join(dir, "should_exclude"), 0777)
		require.NoError(t, err)

		names, err := getLogFilenames(dir)
		require.NoError(t, err)
		expected := []string{}
		require.Equal(t, expected, names)
	})

	t.Run("does not return non-log entries", func(t *testing.T) {
		dir := t.TempDir()
		createFileEmpty(t, dir, "excluded")

		names, err := getLogFilenames(dir)
		require.NoError(t, err)
		expected := []string{}
		require.Equal(t, expected, names)
	})

	t.Run("returns a list of one", func(t *testing.T) {
		dir := t.TempDir()
		createFileEmpty(t, dir, file1)

		names, err := getLogFilenames(dir)
		require.NoError(t, err)
		expected := []string{
			filepath.Join(dir, file1),
		}
		require.Equal(t, expected, names)
	})

	t.Run("returns agent and collector log and event log files", func(t *testing.T) {
		dir := t.TempDir()

		agentEventFile := "elastic-agent-event-log-20230531.ndjson"
		collectorFile := "elastic-otel-collector-20230601.ndjson"
		collectorEventFile := "elastic-otel-collector-event-log-20230602.ndjson"

		createFileEmpty(t, dir, file)
		createFileEmpty(t, dir, agentEventFile)
		createFileEmpty(t, dir, collectorFile)
		createFileEmpty(t, dir, collectorEventFile)

		names, err := getLogFilenames(dir)
		require.NoError(t, err)
		expected := []string{
			filepath.Join(dir, file),
			filepath.Join(dir, agentEventFile),
			filepath.Join(dir, collectorFile),
			filepath.Join(dir, collectorEventFile),
		}
		require.Equal(t, expected, names)
	})
}

func TestSortLogFilenames(t *testing.T) {
	list := []string{
		"elastic-agent-20230529.ndjson",
		"elastic-agent-20230529-1.ndjson",
		"elastic-agent-20230528.ndjson",
		"elastic-agent-20230529-3.ndjson",
		"elastic-agent-20230529-2.ndjson",
		"elastic-agent-20230530-2.ndjson",
		"elastic-agent-20230530-1.ndjson",
		"elastic-agent-20230530.ndjson",
		"elastic-agent-20230528-1.ndjson",
	}
	expected := []string{
		"elastic-agent-20230528.ndjson",
		"elastic-agent-20230528-1.ndjson",
		"elastic-agent-20230529.ndjson",
		"elastic-agent-20230529-1.ndjson",
		"elastic-agent-20230529-2.ndjson",
		"elastic-agent-20230529-3.ndjson",
		"elastic-agent-20230530.ndjson",
		"elastic-agent-20230530-1.ndjson",
		"elastic-agent-20230530-2.ndjson",
	}
	sortLogFilenames(list)
	require.Equal(t, expected, list)
}

func TestPrintLogs(t *testing.T) {
	cases := []struct {
		name     string
		files    []testFile
		lines    int
		expected string
	}{
		{
			name:     "outputs no lines if there are no log files",
			lines:    100,
			expected: "",
		},
		{
			name: "outputs max number of lines from a single file",
			files: []testFile{
				{
					name:    file1,
					content: generateLines(line1, 1, 20),
				},
			},
			lines:    100,
			expected: generateLines(line1, 1, 20),
		},
		{
			name: "outputs last N lines from the last file only",
			files: []testFile{
				// not ordered on purpose
				{
					name:    file2,
					content: generateLines(line2, 1, 20),
				},
				{
					name:    file3,
					content: generateLines(line3, 1, 30),
				},
				{
					name:    file1,
					content: generateLines(line1, 1, 10),
				},
			},
			lines:    15,
			expected: generateLines(line3, 16, 30),
		},
		{
			name: "outputs last N lines from 2 files gluing them together",
			files: []testFile{
				// not ordered on purpose
				{
					name:    file2,
					content: generateLines(line2, 1, 20),
				},
				{
					name:    file3,
					content: generateLines(line3, 1, 30),
				},
				{
					name:    file1,
					content: generateLines(line1, 1, 10),
				},
			},
			lines:    40,
			expected: generateLines(line2, 11, 20) + generateLines(line3, 1, 30),
		},
		{
			name: "outputs all lines from all files gluing them together",
			files: []testFile{
				// not ordered on purpose
				{
					name:    file2,
					content: generateLines(line2, 1, 20),
				},
				{
					name:    file3,
					content: generateLines(line3, 1, 30),
				},
				{
					name:    file1,
					content: generateLines(line1, 1, 10),
				},
			},
			lines:    100,
			expected: generateLines(line1, 1, 10) + generateLines(line2, 1, 20) + generateLines(line3, 1, 30),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				createFileContent(t, dir, f.name, bytes.NewBuffer([]byte(f.content)))
			}
			result := bytes.NewBuffer(nil)
			err := printLogs(t.Context(), result, dir, tc.lines, false, nil, nil)
			require.NoError(t, err)

			require.Equal(t, tc.expected, result.String())
		})
	}

	const waitUntilMatchTimeout = 5 * time.Second
	t.Run("returns tail and then follows the logs", func(t *testing.T) {
		dir := t.TempDir()
		createFileContent(t, dir, file1, bytes.NewBuffer([]byte(generateLines(line1, 1, 10))))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		logResult := newChanWriter()
		errChan := make(chan error)
		go func() {
			errChan <- printLogs(ctx, logResult, dir, 5, true, nil, nil)
		}()

		var expected string
		t.Run("tails the file", func(t *testing.T) {
			expected = generateLines(line1, 6, 10)
			err := logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("detects new lines and prints them", func(t *testing.T) {
			f, err := os.OpenFile(filepath.Join(dir, file1), os.O_WRONLY|os.O_APPEND, 0)
			require.NoError(t, err)
			_, err = f.WriteString(generateLines(line1, 11, 20))
			require.NoError(t, err)
			f.Close()

			expected += generateLines(line1, 11, 20)
			err = logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("detects a new file and switches to it", func(t *testing.T) {
			createFileContent(t, dir, file2, bytes.NewBuffer([]byte(generateLines(line2, 1, 20))))

			expected += generateLines(line2, 1, 20)
			err := logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("detects another file and switches to it", func(t *testing.T) {
			createFileContent(t, dir, file3, bytes.NewBuffer([]byte(generateLines(line3, 1, 30))))

			expected += generateLines(line3, 1, 30)
			err := logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("handles interruption correctly", func(t *testing.T) {
			cancel()
			select {
			case err := <-errChan:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(2 * time.Second):
				require.FailNow(t, "context must stop logs following")
			}
		})
	})

	t.Run("returns tail and then follows the logs with filter and modifier", func(t *testing.T) {
		dir := t.TempDir()
		content := []byte(`{"component":{"id":"match"}, "message":"test1"}
{"component":{"id":"non-match"}, "message":"test2"}
{"component":{"id":"match"}, "message":"test3"}
{"component":{"id":"match"}, "message":"test4"}
{"component":{"id":"non-match"}, "message":"test5"}
{"component":{"id":"match"}, "message":"test6"}
`)

		createFileContent(t, dir, file1, bytes.NewBuffer(content))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		logResult := newChanWriter()
		errChan := make(chan error)
		go func() {
			errChan <- printLogs(ctx, logResult, dir, 3, true, createComponentFilter("match"), exclamationModifier)
		}()

		var expected string

		t.Run("tails filtering the file", func(t *testing.T) {
			expected = `!{"component":{"id":"match"}, "message":"test3"}!
!{"component":{"id":"match"}, "message":"test4"}!
!{"component":{"id":"match"}, "message":"test6"}!
`
			err := logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("detects new lines and prints them with filter", func(t *testing.T) {
			f, err := os.OpenFile(filepath.Join(dir, file1), os.O_WRONLY|os.O_APPEND, 0)
			require.NoError(t, err)

			content := `{"component":{"id":"match"}, "message":"test7"}
{"component":{"id":"non-match"}, "message":"test8"}
{"component":{"id":"match"}, "message":"test9"}
{"component":{"id":"match"}, "message":"test10"}
{"component":{"id":"non-match"}, "message":"test11"}
{"component":{"id":"match"}, "message":"test12"}
`

			_, err = f.WriteString(content)
			require.NoError(t, err)
			f.Close()

			time.Sleep(watchInterval)

			expected += `!{"component":{"id":"match"}, "message":"test7"}!
!{"component":{"id":"match"}, "message":"test9"}!
!{"component":{"id":"match"}, "message":"test10"}!
!{"component":{"id":"match"}, "message":"test12"}!
`

			err = logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("detects a new file and switches to it with filter", func(t *testing.T) {
			content := `{"component":{"id":"match"}, "message":"test13"}
{"component":{"id":"non-match"}, "message":"test14"}
{"component":{"id":"match"}, "message":"test15"}
`

			createFileContent(t, dir, file2, bytes.NewBuffer([]byte(content)))

			time.Sleep(watchInterval)

			expected += `!{"component":{"id":"match"}, "message":"test13"}!
!{"component":{"id":"match"}, "message":"test15"}!
`

			err := logResult.waitUntilMatch(t.Context(), expected, waitUntilMatchTimeout)
			require.NoError(t, err)
		})

		t.Run("handles interruption correctly", func(t *testing.T) {
			cancel()
			select {
			case err := <-errChan:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				require.FailNow(t, "context must stop logs following")
			}
		})
	})
}

func TestPrintLogFile(t *testing.T) {
	testBufferSize := 64
	cases := []struct {
		name      string
		fileLines int
		lines     int
		expLines  int
		expected  string
	}{
		{
			name:      "outputs no lines if the file is empty",
			fileLines: 0,
			lines:     100,
			expLines:  0,
			expected:  "",
		},
		{
			name:      "outputs max number lines from a single file that fits in the buffer",
			fileLines: 5,
			lines:     100,
			expLines:  5,
			expected:  generateLines(line1, 1, 5),
		},
		{
			name:      "outputs number lines from a single file that fits in the buffer",
			fileLines: 5,
			lines:     3,
			expLines:  3,
			expected:  generateLines(line1, 3, 5),
		},
		{
			name:      "outputs number lines from a single file that does not fit in the buffer",
			fileLines: 500,
			lines:     400,
			expLines:  400,
			expected:  generateLines(line1, 101, 500),
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			content := ""
			if tc.fileLines > 0 {
				content = generateLines(line1, 1, tc.fileLines)
			}

			filename := fmt.Sprintf("test-%d", i)
			createFileContent(t, dir, filename, bytes.NewBuffer([]byte(content)))

			sw := &stackWriter{}

			buf := make([]byte, testBufferSize)

			printed, err := printLogFile(filepath.Join(dir, filename), tc.lines, sw, buf)
			require.NoError(t, err)

			result := bytes.NewBuffer(nil)
			err = sw.PopAll(result)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, result.String())
			assert.Equal(t, tc.expLines, printed)
		})
	}

	matchingEntry := []byte(`{"component":{"id":"testID"}}` + "\n")
	nonMatchingEntry := []byte(`{"component":{"id":"NO_MATCH"}}` + "\n")
	matchingID := "testID"

	t.Run("filter entries with the given filter", func(t *testing.T) {
		dir := t.TempDir()
		var entries []byte

		entries = append(entries, matchingEntry...)
		entries = append(entries, matchingEntry...)
		entries = append(entries, nonMatchingEntry...)
		entries = append(entries, matchingEntry...)

		createFileContent(t, dir, "test.ndjson", bytes.NewBuffer(entries))

		sw := &stackWriter{
			filter: createComponentFilter(matchingID),
		}
		testBuffer := make([]byte, 16) // so the buffer is not aligned
		_, err := printLogFile(filepath.Join(dir, "test.ndjson"), 2, sw, testBuffer)
		require.NoError(t, err)

		var expected []byte
		expected = append(expected, matchingEntry...)
		expected = append(expected, matchingEntry...)
		w := bytes.NewBuffer(nil)
		err = sw.PopAll(w)
		require.NoError(t, err)
		require.Equal(t, string(expected), w.String())
	})

	t.Run("filters out all entries", func(t *testing.T) {
		dir := t.TempDir()
		var entries []byte

		entries = append(entries, nonMatchingEntry...)
		entries = append(entries, nonMatchingEntry...)
		entries = append(entries, nonMatchingEntry...)

		createFileContent(t, dir, "test.ndjson", bytes.NewBuffer(entries))

		sw := &stackWriter{
			filter: createComponentFilter(matchingID),
		}

		testBuffer := make([]byte, 16) // so the buffer is not aligned
		_, err := printLogFile(filepath.Join(dir, "test.ndjson"), 2, sw, testBuffer)
		require.NoError(t, err)

		w := bytes.NewBuffer(nil)
		err = sw.PopAll(w)
		require.NoError(t, err)

		require.Equal(t, "", w.String())
	})

	t.Run("modifies entries with the given modifier", func(t *testing.T) {
		dir := t.TempDir()
		entries := []byte("first\nsecond\n")

		createFileContent(t, dir, "test.ndjson", bytes.NewBuffer(entries))

		sw := &stackWriter{
			modifier: exclamationModifier,
		}
		testBuffer := make([]byte, 4) // so the buffer is not aligned
		_, err := printLogFile(filepath.Join(dir, "test.ndjson"), 2, sw, testBuffer)
		require.NoError(t, err)

		expected := []byte("!first!\n!second!\n")
		w := bytes.NewBuffer(nil)
		err = sw.PopAll(w)
		require.NoError(t, err)
		require.Equal(t, string(expected), w.String())
	})
}

func TestColorModifier(t *testing.T) {
	t.Skip() // remove if you want to see examples of the messages on your terminal
	cases := []struct {
		name string
		msg  []byte
	}{
		{
			name: "debug",
			msg:  []byte(`{"level": "debug", "message": "this is an example"}`),
		},
		{
			name: "info",
			msg:  []byte(`{"level": "info", "message": "this is an example"}`),
		},
		{
			name: "warning",
			msg:  []byte(`{"level": "warning", "message": "this is an example"}`),
		},
		{
			name: "error",
			msg:  []byte(`{"level": "error", "message": "this is an example"}`),
		},
		{
			name: "critical",
			msg:  []byte(`{"level": "critical", "message": "this is an example"}`),
		},
	}

	for _, tc := range cases {
		//nolint:forbidigo // for testing purposes
		fmt.Println(string(addColorModifier(tc.msg)))
	}
}

func TestCreateComponentFilter(t *testing.T) {
	cases := []struct {
		name        string
		componentID string
		entry       []byte
		exp         bool
	}{
		{
			name:        "returns false if the component ID does not match",
			componentID: "requiredID",
			entry:       []byte(`{"component":{"id":"doesNotMatch"}}`),
			exp:         false,
		},
		{
			name:        "returns false if the entry is not valid JSON",
			componentID: "requiredID",
			entry:       []byte(`{"}`),
			exp:         false,
		},
		{
			name:        "returns true if the entry has matching component ID",
			componentID: "requiredID",
			entry:       []byte(`{"component":{"id":"requiredID"}}`),
			exp:         true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			filter := createComponentFilter(tc.componentID)
			require.Equal(t, tc.exp, filter(tc.entry))
		})
	}
}

func generateLines(prefix string, start, end int) string {
	b := strings.Builder{}
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "%s: %d\n", prefix, i)
	}
	return b.String()
}

func createFileEmpty(t *testing.T, dir, name string) {
	createFileContent(t, dir, name, nil)
}

func createFileContent(t *testing.T, dir, name string, content io.Reader) {
	f, err := os.Create(filepath.Join(dir, name))
	require.NoError(t, err)
	defer f.Close()
	if content != nil {
		_, err = io.Copy(f, content)
		require.NoError(t, err)
	}
}

// chanWriter is a simple implementation of the io.Writer interface that
// directs written data at the given channel. This lets us safely monitor
// what is being written during an asynchronous test where printLogs
// is still actively writing to the target io.Writer.
type chanWriter struct {
	ch chan []byte

	// result contains the concatenation of all data that has come through
	// the channel so far. It should only be accessed on the main test
	// goroutine, preferably via the helper function waitUntilMatch, to
	// avoid race conditions.
	result []byte
}

func newChanWriter() *chanWriter {
	return &chanWriter{ch: make(chan []byte)}
}

// Implements the io.Writer interface, to listen for new data
func (cw *chanWriter) Write(p []byte) (int, error) {
	cw.ch <- p
	return len(p), nil
}

// waitUntilMatch waits until the accumulated output matches the expected string.
//
// The timeout is based on data idleness and resets each time new data arrives.
// Returns nil on match, or an error if the timeout expires or the context is canceled.
func (cw *chanWriter) waitUntilMatch(
	ctx context.Context,
	expected string,
	timeout time.Duration,
) error {
	timeoutChan := time.NewTimer(timeout)

loop:
	for {
		if len(cw.result) > len(expected) && string(cw.result) != expected {
			break loop
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case data := <-cw.ch:
			timeoutChan.Stop()
			cw.result = append(cw.result, data...)
			if string(cw.result) == expected {
				return nil
			}
			timeoutChan.Reset(timeout)
		case <-timeoutChan.C:
			break loop
		}
	}
	return fmt.Errorf("timed out waiting for output to match. got:\n%v\nexpected:\n%v", string(cw.result), expected)
}

func TestCobraCmd(t *testing.T) {
	expectedLines := 10
	testingStreams, _, out, _ := cli.NewTestingIOStreams()

	cmd := newLogsCommandWithArgs(nil, testingStreams)
	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(logsDir, "events")

	if err := cmd.Flags().Set("number", "10"); err != nil {
		t.Fatalf("could not set flags: %s", err)
	}

	filename := fmt.Sprintf("elastic-agent-%s.ndjson", time.Now().Format("20060102"))
	createFileContent(t, logsDir, filename, bytes.NewBuffer([]byte(generateLines("foo", 1, 10))))

	if err := os.MkdirAll(eventLogsDir, 0750); err != nil {
		t.Fatalf("could not create folder for event log files: %s", err)
	}

	eventFilename := fmt.Sprintf("elastic-agent-event-log-%s.ndjson", time.Now().Format("20060102"))
	createFileContent(t, eventLogsDir, eventFilename, bytes.NewBuffer([]byte(generateLines("event", 1, 10))))

	if err := logsCmd(testingStreams, cmd, logsDir, eventLogsDir); err != nil {
		t.Errorf("did not expect an error calling logsCmd: %s", err)
	}

	s := bufio.NewScanner(out)
	count := 0
	lines := []string{}
	for s.Scan() {
		lines = append(lines, s.Text())
		count++
	}
	require.NoError(t, s.Err())

	// The events log file might not be read, so if we get all the lines
	// from the normal log file, we consider a success. Anything extra
	// is a bonus
	if count < expectedLines {
		t.Errorf("expecting at least %d log lines, got %d instead", expectedLines, count)
		t.Logf("Log lines:\n%s", strings.Join(lines, "\n"))
	}
}

// TestLogsCmdWithoutEventLogsDirectory runs the logs command for an Agent that is not running and has not written an
// event, so the events directory does not exist, and checks that the command keeps following the logs. It must not
// depend on the text of the error of a missing directory or on the separator of the path, which differ between
// operating systems: Windows reports a missing file differently from Linux.
func TestLogsCmdWithoutEventLogsDirectory(t *testing.T) {
	const marker = "marker-line"
	streams, _, out, _ := cli.NewTestingIOStreams()
	cmd := newLogsCommandWithArgs(nil, streams)
	require.NoError(t, cmd.Flags().Set("follow", "true"))
	cmd.SetContext(t.Context())

	logsDir := t.TempDir()
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString(marker+"\n"))
	// the directory name alone, so the check must not rely on the parent path
	eventLogsDir := filepath.Join(t.TempDir(), "events")

	var cmdErr error
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		cmdErr = logsCmd(streams, cmd, logsDir, eventLogsDir)
	}()
	// The context of the test is done just before the cleanup, which stops the command. Wait for it, so that it does
	// not use the directories when they are removed.
	t.Cleanup(func() { <-returned })

	// Following, the command only returns when it fails or when the context is done, so any return before that is
	// a failure. Without --follow it would return as soon as the logs are printed.
	failIfReturned := func(wait time.Duration) {
		t.Helper()
		select {
		case <-returned:
			t.Fatalf("the command returned while it must follow the logs: %v", cmdErr)
		case <-time.After(wait):
		}
	}

	// Wait until the command prints the logs: it is following them.
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(out.String(), marker) {
		require.True(t, time.Now().Before(deadline), "the command did not print the logs")
		failIfReturned(10 * time.Millisecond)
	}
	// The events part starts next to the logs part and a failure of it returns within microseconds, give it the time.
	failIfReturned(500 * time.Millisecond)
}

func TestIsMissingDir(t *testing.T) {
	dir := filepath.Join("data", "logs", "events")
	wrap := func(err error) error {
		return fmt.Errorf("failed to fetch log filenames: failed to list logs directory: %w", err)
	}

	tests := map[string]struct {
		err  error
		want bool
	}{
		"missing directory, ENOENT":       {err: wrap(&fs.PathError{Op: "open", Path: dir, Err: syscall.ENOENT}), want: true},
		"missing directory, ErrNotExist":  {err: wrap(&fs.PathError{Op: "open", Path: dir, Err: fs.ErrNotExist}), want: true},
		"missing directory, unclean path": {err: wrap(&fs.PathError{Op: "open", Path: dir + string(filepath.Separator), Err: fs.ErrNotExist}), want: true},
		"missing log file in directory":   {err: wrap(&fs.PathError{Op: "open", Path: filepath.Join(dir, "elastic-agent-1.ndjson"), Err: fs.ErrNotExist}), want: false},
		"other directory":                 {err: wrap(&fs.PathError{Op: "open", Path: "other", Err: fs.ErrNotExist}), want: false},
		"permission denied":               {err: wrap(&fs.PathError{Op: "open", Path: dir, Err: fs.ErrPermission}), want: false},
		"not a path error":                {err: errors.New("boom"), want: false},
		"nil":                             {err: nil, want: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, isMissingDir(tc.err, dir))
		})
	}
}

// TestIsMissingDirDirectoryCreatedAfterError covers the start of the Agent: the error of a missing directory is
// returned, the Agent creates the directory when it logs the first event, and only then the error is classified.
func TestIsMissingDirDirectoryCreatedAfterError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "events")
	_, err := getLogFilenames(dir)
	require.Error(t, err)

	require.NoError(t, os.Mkdir(dir, 0o755))

	assert.True(t, isMissingDir(err, dir), "the missing directory must be tolerated after it was created")
}

// newTestLogsCmd returns the logs command with the flags set from flags.
func newTestLogsCmd(t *testing.T, streams *cli.IOStreams, flags map[string]string) *cobra.Command {
	t.Helper()
	cmd := newLogsCommandWithArgs(nil, streams)
	require.NoError(t, cmd.Flags().Set("no-color", "true"))
	for name, value := range flags {
		require.NoError(t, cmd.Flags().Set(name, value))
	}
	cmd.SetContext(t.Context())
	return cmd
}

// TestLogsCmdPrintsAgentLogsThenEventLogs checks that a run without --follow prints everything, Agent logs first and
// event logs second, every time. The event logs are large so that they take longer to print than the Agent logs.
func TestLogsCmdPrintsAgentLogsThenEventLogs(t *testing.T) {
	const numLines = 2000
	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(logsDir, "events")
	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString(generateLines("agent", 1, 3)))
	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson",
		bytes.NewBufferString(generateLines("event", 1, numLines)))

	expected := generateLines("agent", 1, 3) + generateLines("event", 1, numLines)

	for i := 0; i < 20; i++ {
		streams, _, out, _ := cli.NewTestingIOStreams()
		cmd := newTestLogsCmd(t, streams, map[string]string{"number": fmt.Sprint(numLines)})

		require.NoError(t, logsCmd(streams, cmd, logsDir, eventLogsDir))
		require.Equal(t, expected, out.String(), "run %d", i)
	}
}

func TestLogsCmdWithoutEventLogsDirectoryNotFollowing(t *testing.T) {
	logsDir := t.TempDir()
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString(generateLines("agent", 1, 3)))

	streams, _, out, _ := cli.NewTestingIOStreams()
	cmd := newTestLogsCmd(t, streams, nil)

	require.NoError(t, logsCmd(streams, cmd, logsDir, filepath.Join(logsDir, "events")))
	assert.Equal(t, generateLines("agent", 1, 3), out.String())
}

// TestLogsCmdFailingPartDoesNotHideTheOther makes the event logs part fail and checks that the Agent logs are
// printed and that the error is returned. An events path that is a file makes the listing fail with an error other
// than a missing directory on every operating system.
func TestLogsCmdFailingPartDoesNotHideTheOther(t *testing.T) {
	logsDir := t.TempDir()
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString(generateLines("agent", 1, 3)))
	eventLogsDir := filepath.Join(logsDir, "events")
	createFileContent(t, logsDir, "events", nil)

	streams, _, out, _ := cli.NewTestingIOStreams()
	cmd := newTestLogsCmd(t, streams, nil)

	err := logsCmd(streams, cmd, logsDir, eventLogsDir)
	require.ErrorContains(t, err, "failed to get event logs")
	assert.Equal(t, generateLines("agent", 1, 3), out.String())
}

// TestLogsCmdFailingAgentLogsStillPrintsEvents is the opposite order of the test above.
func TestLogsCmdFailingAgentLogsStillPrintsEvents(t *testing.T) {
	dir := t.TempDir()
	logsDir := filepath.Join(dir, "missing")
	eventLogsDir := filepath.Join(dir, "events")
	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson",
		bytes.NewBufferString(generateLines("event", 1, 3)))

	streams, _, out, _ := cli.NewTestingIOStreams()
	cmd := newTestLogsCmd(t, streams, nil)

	err := logsCmd(streams, cmd, logsDir, eventLogsDir)
	require.ErrorContains(t, err, "failed to get logs")
	assert.Equal(t, generateLines("event", 1, 3), out.String())
}

func TestLogsCmdExcludeEvents(t *testing.T) {
	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(logsDir, "events")
	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString(generateLines("agent", 1, 3)))
	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson",
		bytes.NewBufferString(generateLines("event", 1, 3)))

	streams, _, out, _ := cli.NewTestingIOStreams()
	cmd := newTestLogsCmd(t, streams, map[string]string{"exclude-events": "true"})

	require.NoError(t, logsCmd(streams, cmd, logsDir, eventLogsDir))
	assert.Equal(t, generateLines("agent", 1, 3), out.String())
}

// TestLogsCmdFollowPicksUpEventLogsDirectory creates the events directory after the command started.
func TestLogsCmdFollowPicksUpEventLogsDirectory(t *testing.T) {
	prev := eventLogsRetryInterval
	eventLogsRetryInterval = 10 * time.Millisecond
	t.Cleanup(func() { eventLogsRetryInterval = prev })

	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(logsDir, "events")
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString("agent-line\n"))

	streams, _, out, _ := cli.NewTestingIOStreams()
	cmd := newTestLogsCmd(t, streams, map[string]string{"follow": "true"})
	ctx, cancel := context.WithCancel(t.Context())
	cmd.SetContext(ctx)

	var cmdErr error
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		cmdErr = logsCmd(streams, cmd, logsDir, eventLogsDir)
	}()
	t.Cleanup(func() {
		cancel()
		<-returned
	})

	require.Eventually(t, func() bool { return strings.Contains(out.String(), "agent-line") },
		30*time.Second, 10*time.Millisecond, "the Agent logs were not printed")

	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson", bytes.NewBufferString("event-line\n"))

	require.Eventually(t, func() bool { return strings.Contains(out.String(), "event-line") },
		30*time.Second, 10*time.Millisecond, "the event logs created after the start were not printed")

	select {
	case <-returned:
		t.Fatalf("the command returned while following: %v", cmdErr)
	default:
	}
}

// TestLogsCmdFollowStopsWhenAPartFails checks that a failing part ends the command when following.
func TestLogsCmdFollowStopsWhenAPartFails(t *testing.T) {
	logsDir := t.TempDir()
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString("agent-line\n"))
	createFileContent(t, logsDir, "events", nil)

	streams, _, _, _ := cli.NewTestingIOStreams()
	cmd := newTestLogsCmd(t, streams, map[string]string{"follow": "true"})

	err := logsCmd(streams, cmd, logsDir, filepath.Join(logsDir, "events"))
	require.ErrorContains(t, err, "failed to get event logs")
	assert.NotErrorIs(t, err, context.Canceled)
}

// startFollowing runs runLogs in the background and returns what it returned once it is done.
func startFollowing(t *testing.T, ctx context.Context, w io.Writer, p logsParams) <-chan error {
	t.Helper()
	p.follow = true
	done := make(chan error, 1)
	go func() { done <- runLogs(ctx, w, p) }()
	return done
}

// syncBuffer is a bytes.Buffer safe for concurrent use.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRunLogsFollowWaitsForLogFileInExistingDirectory checks that an existing but empty events directory is
// followed until a log file shows up in it.
func TestRunLogsFollowWaitsForLogFileInExistingDirectory(t *testing.T) {
	prev := eventLogsRetryInterval
	eventLogsRetryInterval = 10 * time.Millisecond
	t.Cleanup(func() { eventLogsRetryInterval = prev })

	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(logsDir, "events")
	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString("agent-line\n"))

	out := &syncBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := startFollowing(t, ctx, out, logsParams{logsDir: logsDir, eventLogsDir: eventLogsDir, lines: 10})

	require.Eventually(t, func() bool { return strings.Contains(out.String(), "agent-line") },
		30*time.Second, 10*time.Millisecond)
	time.Sleep(2 * watchInterval)
	select {
	case err := <-done:
		t.Fatalf("returned while the events directory was empty: %v", err)
	default:
	}

	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson", bytes.NewBufferString("event-line\n"))
	require.Eventually(t, func() bool { return strings.Contains(out.String(), "event-line") },
		30*time.Second, 10*time.Millisecond, "the event log file created later was not printed")
}

// TestRunLogsFollowEarlyReturnOfOnePartDoesNotStopTheOther checks that a part that finds nothing to print does
// not end the other one: the Agent logs directory is empty at first and the event logs are still followed.
func TestRunLogsFollowEarlyReturnOfOnePartDoesNotStopTheOther(t *testing.T) {
	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(t.TempDir(), "events")
	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson", bytes.NewBufferString("event-1\n"))

	out := &syncBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := startFollowing(t, ctx, out, logsParams{logsDir: logsDir, eventLogsDir: eventLogsDir, lines: 10})

	require.Eventually(t, func() bool { return strings.Contains(out.String(), "event-1") },
		30*time.Second, 10*time.Millisecond)
	time.Sleep(2 * watchInterval)
	select {
	case err := <-done:
		t.Fatalf("returned while the event logs were still followed: %v", err)
	default:
	}

	f, err := os.OpenFile(filepath.Join(eventLogsDir, "elastic-agent-event-log-20260101.ndjson"), os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString("event-2\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString("agent-late\n"))

	require.Eventually(t, func() bool {
		return strings.Contains(out.String(), "event-2") && strings.Contains(out.String(), "agent-late")
	}, 30*time.Second, 10*time.Millisecond, "output: %q", out.String())
}

// TestRunLogsFollowCancellationReportedOnce checks that stopping a follow run returns a single cancellation error.
func TestRunLogsFollowCancellationReportedOnce(t *testing.T) {
	logsDir := t.TempDir()
	eventLogsDir := filepath.Join(t.TempDir(), "events")
	require.NoError(t, os.Mkdir(eventLogsDir, 0o750))
	createFileContent(t, logsDir, "elastic-agent-20260101.ndjson", bytes.NewBufferString("agent-line\n"))
	createFileContent(t, eventLogsDir, "elastic-agent-event-log-20260101.ndjson", bytes.NewBufferString("event-line\n"))

	out := &syncBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := startFollowing(t, ctx, out, logsParams{logsDir: logsDir, eventLogsDir: eventLogsDir, lines: 10})

	require.Eventually(t, func() bool {
		return strings.Contains(out.String(), "agent-line") && strings.Contains(out.String(), "event-line")
	}, 30*time.Second, 10*time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, 1, strings.Count(err.Error(), "context canceled"), "error: %v", err)
		assert.NotContains(t, err.Error(), "failed to get")
	case <-time.After(30 * time.Second):
		t.Fatal("runLogs did not return after the cancellation")
	}
}

func TestLineWriter(t *testing.T) {
	var sink bytes.Buffer
	var writes []string
	out := writerFunc(func(b []byte) (int, error) {
		writes = append(writes, string(b))
		return sink.Write(b)
	})

	lw := &lineWriter{out: out}
	for _, part := range []string{"one", "\ntw", "o\nthr", "ee"} {
		n, err := lw.Write([]byte(part))
		require.NoError(t, err)
		require.Equal(t, len(part), n)
	}
	assert.Equal(t, []string{"one\n", "two\n"}, writes, "only complete lines are written, each in one write")

	lw.Flush()
	assert.Equal(t, "one\ntwo\nthree\n", sink.String())
}

// TestLineWriterConcurrentWriteAndFlush covers the wrapped writer goroutine still writing while the owner flushes.
// It is meaningful under -race.
func TestLineWriterConcurrentWriteAndFlush(t *testing.T) {
	out := &lockedWriter{w: io.Discard}
	lw := &lineWriter{out: out}

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			_, _ = lw.Write([]byte("partial"))
			_, _ = lw.Write([]byte(" line\n"))
		}
	})
	for range 1000 {
		lw.Flush()
	}
	wg.Wait()
	lw.Flush()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }
