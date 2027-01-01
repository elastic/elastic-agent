// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"

	"gopkg.in/yaml.v3"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/kibana"
	"github.com/elastic/beats/v7/pkg/testing/certutil"
	"github.com/elastic/beats/v7/pkg/transport/tlscommon"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/secret"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/vault"
	"github.com/elastic/elastic-agent/internal/pkg/browserca"
	"github.com/elastic/elastic-agent/internal/pkg/cli"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/crypto"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/client"
	"github.com/elastic/elastic-agent/internal/pkg/remote"
	"github.com/elastic/elastic-agent/pkg/core/logger"
)

func TestEnvWithDefault(t *testing.T) {
	def := "default"
	key1 := "ENV_WITH_DEFAULT_1"
	key2 := "ENV_WITH_DEFAULT_2"

	res := envWithDefault(def, key1, key2)

	require.Equal(t, def, res)

	t.Setenv(key1, "key1")

	t.Setenv(key2, "key2")

	res2 := envWithDefault(def, key1, key2)
	require.Equal(t, "key1", res2)
}

func TestEnvBool(t *testing.T) {
	key := "TEST_ENV_BOOL"

	t.Setenv(key, "true")

	res := envBool(key)
	require.True(t, res)
}

func TestEnvTimeout(t *testing.T) {
	key := "TEST_ENV_TIMEOUT"

	t.Setenv(key, "10s")

	res := envTimeout(key)
	require.Equal(t, time.Second*10, res)
}

func TestEnvStringMap(t *testing.T) {
	testCases := []struct {
		name     string
		env      string
		expected map[string]string
	}{
		{
			name: "basic",
			env:  "key1=value1",
			expected: map[string]string{
				"key1": "value1",
			},
		},
		{
			name: "multiple",
			env:  "key1=value1,key2=value2",
			expected: map[string]string{
				"key1": "value1",
				"key2": "value2",
			},
		},
		{
			name: "multiple with quotes",
			env:  `key1=value1,key2="value2"`,
			expected: map[string]string{
				"key1": "value1",
				"key2": "value2",
			},
		},
		{
			name: "multiple with quotes and commas",
			env:  `key1=value1,key2="value2,value3"`,
			expected: map[string]string{
				"key1": "value1",
				"key2": "value2,value3",
			},
		},
		{
			name: "includes value without key",
			env:  "key1=value1,key2=value2, val3",
			expected: map[string]string{
				"key1": "value1",
				"key2": "value2",
			},
		},
		{
			name: "key value with quotes",
			env:  `key1="val2,val2,key3=val4"`,
			expected: map[string]string{
				"key1": "val2,val2,key3=val4",
			},
		},
		{
			name: "key value with quotes and user agent",
			env:  `key1="val2",User-Agent=test-user-agent`,
			expected: map[string]string{
				"key1":       "val2",
				"User-Agent": "test-user-agent",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TEST_ENV_MAP_SLICE", tc.env)
			defer os.Unsetenv("TEST_ENV_MAP_SLICE")
			res := envStringMap("TEST_ENV_MAP_SLICE")
			require.EqualValues(t, tc.expected, res)
		})
	}
}

func TestEnvStringMap_NoEnv(t *testing.T) {
	res := envStringMap("TEST_ENV_MAP_SLICE")
	require.Nil(t, res)
}

func TestContainerTestPaths(t *testing.T) {
	cases := map[string]struct {
		config   string
		expected containerPaths
	}{
		"only_state_path": {
			config: `state_path: /foo/bar/state`,
			expected: containerPaths{
				StatePath:  "/foo/bar/state",
				ConfigPath: "",
				LogsPath:   "",
			},
		},
		"only_config_path": {
			config: `config_path: /foo/bar/config`,
			expected: containerPaths{
				StatePath:  "",
				ConfigPath: "/foo/bar/config",
				LogsPath:   "",
			},
		},
		"only_logs_path": {
			config: `logs_path: /foo/bar/logs`,
			expected: containerPaths{
				StatePath:  "",
				ConfigPath: "",
				LogsPath:   "/foo/bar/logs",
			},
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.NewConfigFrom(c.config)
			require.NoError(t, err)

			var paths containerPaths
			err = cfg.UnpackTo(&paths)
			require.NoError(t, err)

			require.Equal(t, c.expected, paths)
		})
	}
}

func TestBuildEnrollArgs(t *testing.T) {
	cases := map[string]struct {
		cfg    setupConfig
		expect []string
		err    error
	}{
		"service token passes": {
			cfg: setupConfig{
				FleetServer: fleetServerConfig{
					Enable: true,
					Elasticsearch: elasticsearchConfig{
						Host:         "http://localhost:9200",
						ServiceToken: "token-val",
					},
				},
			},
			expect: []string{"--fleet-server-service-token", "token-val"},
			err:    nil,
		},
		"service token path passes": {
			cfg: setupConfig{
				FleetServer: fleetServerConfig{
					Enable: true,
					Elasticsearch: elasticsearchConfig{
						Host:             "http://localhost:9200",
						ServiceTokenPath: "/path/to/token",
					},
				},
			},
			expect: []string{"--fleet-server-service-token-path", "/path/to/token"},
			err:    nil,
		},
		"service token path preferred": {
			cfg: setupConfig{
				FleetServer: fleetServerConfig{
					Enable: true,
					Elasticsearch: elasticsearchConfig{
						Host:             "http://localhost:9200",
						ServiceTokenPath: "/path/to/token",
						ServiceToken:     "token-val",
					},
				},
			},
			expect: []string{"--fleet-server-service-token-path", "/path/to/token"},
			err:    nil,
		},
		"mTLS flags": {
			cfg: setupConfig{
				Fleet: fleetConfig{
					Cert:    "/path/to/agent.crt",
					CertKey: "/path/to/agent.key",
				},
				FleetServer: fleetServerConfig{
					Enable:     true,
					ClientAuth: "optional",
					Elasticsearch: elasticsearchConfig{
						Cert:    "/path/to/es.crt",
						CertKey: "/path/to/es.key",
					},
				},
			},
			expect: []string{"--fleet-server-es-cert", "/path/to/es.crt", "--fleet-server-es-cert-key", "/path/to/es.key", "--fleet-server-client-auth", "optional", "--elastic-agent-cert", "/path/to/agent.crt", "--elastic-agent-cert-key", "/path/to/agent.key"},
			err:    nil,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			args, err := buildEnrollArgs(tc.cfg, "", "")
			if tc.err != nil {
				require.EqualError(t, err, tc.err.Error())
			} else {
				require.NoError(t, err)
			}
			for _, arg := range tc.expect {
				require.Contains(t, args, arg)
			}
		})
	}
}

func TestShouldEnroll(t *testing.T) {
	// enroll token
	enrollmentToken := "test-enroll-token"
	enrollmentTokenHash, err := crypto.GeneratePBKDF2FromPassword([]byte(enrollmentToken))
	require.NoError(t, err)
	enrollmentTokenHashBase64 := base64.StdEncoding.EncodeToString(enrollmentTokenHash)
	enrollmentTokenOther := "test-enroll-token-other"

	// replace token
	replaceToken := "test-replace-token"
	replaceTokenHash, err := crypto.GeneratePBKDF2FromPassword([]byte(replaceToken))
	require.NoError(t, err)
	replaceTokenHashBase64 := base64.StdEncoding.EncodeToString(replaceTokenHash)
	replaceTokenOther := "test-replace-token-other"

	fleetNetworkErr := errors.New("fleet network error")
	// connRefusedErr mimics what net/http returns when nothing is listening on the
	// other end, which is what a Fleet Server run by the agent looks like on a cold start.
	connRefusedErr := &url.Error{
		Op:  "Post",
		URL: "https://localhost:8221/api/fleet/agents/agent-id/acks",
		Err: &net.OpError{
			Op:  "dial",
			Net: "tcp",
			Err: os.NewSyscallError("connect", syscall.ECONNREFUSED),
		},
	}
	for name, tc := range map[string]struct {
		cfg                  setupConfig
		statFn               func(path string) (os.FileInfo, error)
		encryptedDiskStoreFn func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage
		fleetClientFn        func(t *testing.T) client.Sender
		expectedSavedConfig  func(t *testing.T, savedConfig *configuration.Configuration)
		expectedShouldEnroll bool
		expectedErr          error
		expectedErrContains  string
	}{
		"should not enroll if fleet enroll is disabled": {
			cfg:                  setupConfig{Fleet: fleetConfig{Enroll: false}},
			expectedShouldEnroll: false,
		},
		"should enroll if fleet force is true": {
			cfg:                  setupConfig{Fleet: fleetConfig{Enroll: true, Force: true}},
			expectedShouldEnroll: true,
		},
		"should enroll if config file does not exist": {
			statFn:               func(path string) (os.FileInfo, error) { return nil, os.ErrNotExist },
			cfg:                  setupConfig{Fleet: fleetConfig{Enroll: true}},
			expectedShouldEnroll: true,
		},
		"should enroll on agent id but no existing id": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", ID: "diff-agent-id"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "test-hash"
  hosts:
    - host1
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll on agent id but diff agent id": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", ID: "diff-agent-id"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "test-hash"
  hosts:
    - host1
  agent:
    id: "agent-id"
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll when stored hosts are empty": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  host: ""
  hosts: []
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should error on invalid fleet url": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "%%"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  hosts:
    - host1
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedErrContains: "failed to parse fleet URL",
		},
		"should enroll on fleet url change": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "test-hash"
  hosts:
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll on fleet url change with scheme": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "test-hash"
  hosts:
    - host2:8220
    - host3:8220
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll on fleet protocol change": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "http"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll on fleet path change": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220/new", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "https"
  path: "/old"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll when fleet url has no scheme and does not match stored host": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1:8220"}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "test-hash"
  hosts:
    - host2:8220
    - host3:8220
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should not enroll when fleet url has no scheme and matches stored host": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1:8220", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll when fleet url has scheme matching stored host": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				// Pre-policy-update layout: host stored without scheme, protocol stored separately.
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll when fleet url has scheme matching stored host with full url (post-policy-update layout)": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				// Post-policy-update layout: fleet policy update stores full URLs in hosts and
				// clears the separate protocol/host fields (see handler_action_policy_change.go).
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - "https://host1:8220"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll on trailing slashes in fleet path": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220/fleet//", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "https"
  path: "/fleet"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll on trailing slash in stored fleet path": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220/fleet", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "https"
  path: "/fleet/"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll on trailing slash in full fleet url": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220/fleet/", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - "https://host1:8220/fleet"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll with own fleet server when stored host is the internal endpoint": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			// FLEET_URL is not set when the agent runs its own Fleet Server; enrollment is pointed at
			// the internal endpoint instead (see enrollCmd.prepareFleetTLS).
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "localhost:8221"
  protocol: "https"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll with own fleet server when stored host is the internal endpoint as a full url": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - "https://localhost:8221"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll with own fleet server when fleet url is also set": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			// FLEET_URL is ignored when the agent runs its own Fleet Server; the stored
			// configuration always points at the internal endpoint.
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, URL: "https://fleet.example.com:8220", EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "localhost:8221"
  protocol: "https"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll with insecure own fleet server when stored host is the internal endpoint": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true, InsecureHTTP: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "localhost:8221"
  protocol: "http"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should enroll with own fleet server when the stored protocol differs from the internal endpoint": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			// Stored configuration is from a previous insecure run, the agent is now
			// configured to run Fleet Server over TLS.
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "localhost:8221"
  protocol: "http"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll with own fleet server when stored host is a remote fleet server": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			// Stored configuration is from an enrollment into a remote Fleet Server, the
			// agent is now configured to run its own Fleet Server.
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "fleet.example.com:8220"
  protocol: "https"
agent:
  id: "agent-id"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should not enroll with own fleet server when fleet server is not listening yet": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			// shouldFleetEnroll runs before the agent's own Fleet Server is started, so the
			// API key cannot be validated. That must not discard the existing enrollment.
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "localhost:8221"
  protocol: "https"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil, connRefusedErr).Times(3)
				return m
			},
			expectedShouldEnroll: false,
		},
		"should enroll with own fleet server when the api key was revoked": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg: setupConfig{
				Fleet:       fleetConfig{Enroll: true, EnrollmentToken: enrollmentToken},
				FleetServer: fleetServerConfig{Enable: true},
			},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  host: "localhost:8221"
  protocol: "https"
agent:
  id: "fleet-server-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil, client.ErrInvalidAPIKey).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should not enroll when a remote fleet server is unreachable": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "https://host1:8220", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1:8220
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil, connRefusedErr).Times(3)
				return m
			},
			expectedShouldEnroll: false,
		},
		"should enroll on fleet token change": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentTokenOther}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll on replace token change": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken, ReplaceToken: replaceTokenOther}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  replace_token_hash: "`+replaceTokenHashBase64+`"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			expectedShouldEnroll: true,
		},
		"should enroll on unauthorized api": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				tries := 0
				m := client.NewMockSender(t)
				call := m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				call.Run(func(args mock.Arguments) {
					if tries <= 1 {
						call.Return(nil, fleetNetworkErr)
					} else {
						call.Return(nil, client.ErrInvalidAPIKey)
					}
					tries++
				}).Times(3)
				return m
			},
			expectedShouldEnroll: true,
		},
		"should not enroll on no changes": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				tries := 0
				m := client.NewMockSender(t)
				call := m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				call.Run(func(args mock.Arguments) {
					if tries <= 1 {
						call.Return(nil, fleetNetworkErr)
					} else {
						call.Return(&http.Response{
							StatusCode: http.StatusOK,
							Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
						}, nil)
					}
					tries++
				}).Times(3)
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll when agent id is stored under top-level agent key (real enrollment layout)": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				// Real enrollment stores agent ID under top-level "agent.id", not "fleet.agent.id".
				// Fleet.Info.ID will be empty; Settings.ID will hold "real-agent-id".
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1
  protocol: "https"
agent:
  id: "real-agent-id"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				call := m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				// Verify the ACK request uses the correct agent ID path ("/real-agent-id/")
				call.Run(func(args mock.Arguments) {
					path := args.Get(2).(string)
					require.Contains(t, path, "real-agent-id", "ACK request should use agent ID from Settings.ID")
					call.Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil)
				}).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll on no changes with agent ID and replace token": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", ID: "custom-id", EnrollmentToken: enrollmentToken, ReplaceToken: replaceToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  replace_token_hash: "`+replaceTokenHashBase64+`"
  hosts:
    - host1
    - host2
    - host3
  agent:
    id: "custom-id"
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				tries := 0
				m := client.NewMockSender(t)
				call := m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				call.Run(func(args mock.Arguments) {
					if tries <= 1 {
						call.Return(nil, fleetNetworkErr)
					} else {
						call.Return(&http.Response{
							StatusCode: http.StatusOK,
							Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
						}, nil)
					}
					tries++
				}).Times(3)
				return m
			},
			expectedShouldEnroll: false,
		},
		"should fail on fleet network errors": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  enrollment_token_hash: "`+enrollmentTokenHashBase64+`"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(nil, fleetNetworkErr).Times(3)
				return m
			},
			expectedErr: fleetNetworkErr,
		},
		"should not update the enrollment token hash if it does not exist in setup configuration": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: ""}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not update the replace token hash if it does not exist in setup configuration": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: "", ReplaceToken: ""}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedShouldEnroll: false,
		},
		"should not enroll on no changes and update the stored enrollment token hash": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				m.On("Save", mock.Anything).Run(func(args mock.Arguments) {
					reader := args.Get(0).(io.Reader)
					data, _ := io.ReadAll(reader)
					_ = yaml.Unmarshal(data, savedConfig)
				}).Return(nil).Times(0)
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedSavedConfig: func(t *testing.T, savedConfig *configuration.Configuration) {
				require.NotNil(t, savedConfig)
				require.NotNil(t, savedConfig.Fleet)
				enrollmentTokeHash, err := base64.StdEncoding.DecodeString(savedConfig.Fleet.EnrollmentTokenHash)
				require.NoError(t, err)
				require.NoError(t, crypto.ComparePBKDF2HashAndPassword(enrollmentTokeHash, []byte(enrollmentToken)))
			},
			expectedShouldEnroll: false,
		},
		"should not enroll on no changes and update the stored enrollment and replace token hash": {
			statFn: func(path string) (os.FileInfo, error) { return nil, nil },
			cfg:    setupConfig{Fleet: fleetConfig{Enroll: true, URL: "host1", EnrollmentToken: enrollmentToken, ReplaceToken: replaceToken}},
			encryptedDiskStoreFn: func(t *testing.T, savedConfig *configuration.Configuration) storage.Storage {
				m := storage.NewMockStorage(t)
				m.On("Load").Return(io.NopCloser(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "test-key"
  hosts:
    - host1
    - host2
    - host3
  agent:
  protocol: "https"`)), nil).Once()
				m.On("Save", mock.Anything).Run(func(args mock.Arguments) {
					reader := args.Get(0).(io.Reader)
					data, _ := io.ReadAll(reader)
					_ = yaml.Unmarshal(data, savedConfig)
				}).Return(nil).Times(0)
				return m
			},
			fleetClientFn: func(t *testing.T) client.Sender {
				m := client.NewMockSender(t)
				m.On("Send", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
					Return(&http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"action": "acks", "items":[]}`)),
					}, nil).Once()
				return m
			},
			expectedSavedConfig: func(t *testing.T, savedConfig *configuration.Configuration) {
				require.NotNil(t, savedConfig)
				require.NotNil(t, savedConfig.Fleet)
				enrollmentTokenHash, err := base64.StdEncoding.DecodeString(savedConfig.Fleet.EnrollmentTokenHash)
				require.NoError(t, err)
				require.NoError(t, crypto.ComparePBKDF2HashAndPassword(enrollmentTokenHash, []byte(enrollmentToken)))
				replaceTokenHash, err := base64.StdEncoding.DecodeString(savedConfig.Fleet.ReplaceTokenHash)
				require.NoError(t, err)
				require.NoError(t, crypto.ComparePBKDF2HashAndPassword(replaceTokenHash, []byte(replaceToken)))
			},
			expectedShouldEnroll: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			savedConfig := &configuration.Configuration{}
			if tc.statFn != nil {
				oldStatFn := statAgentConfigFile
				statAgentConfigFile = tc.statFn
				t.Cleanup(func() {
					statAgentConfigFile = oldStatFn
				})
			}
			if tc.encryptedDiskStoreFn != nil {
				oldEncryptedDiskStore := newEncryptedDiskStore
				newEncryptedDiskStore = func(ctx context.Context, target string, opts ...storage.EncryptedOptionFunc) (storage.Storage, error) {
					return tc.encryptedDiskStoreFn(t, savedConfig), nil
				}
				t.Cleanup(func() {
					newEncryptedDiskStore = oldEncryptedDiskStore
				})
			}
			if tc.fleetClientFn != nil {
				oldFleetClient := newFleetClient
				newFleetClient = func(log *logger.Logger, apiKey string, cfg remote.Config) (client.Sender, error) {
					return tc.fleetClientFn(t), nil
				}
				t.Cleanup(func() {
					newFleetClient = oldFleetClient
				})
			}
			actualShouldEnroll, err := shouldFleetEnroll(tc.cfg)
			if tc.expectedErr != nil {
				require.ErrorIs(t, err, tc.expectedErr)
				return
			}
			if tc.expectedErrContains != "" {
				require.ErrorContains(t, err, tc.expectedErrContains)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expectedShouldEnroll, actualShouldEnroll)
			if tc.expectedSavedConfig != nil {
				tc.expectedSavedConfig(t, savedConfig)
			}
		})
	}
}

func TestBuildFleetServerConnStr(t *testing.T) {
	for name, tc := range map[string]struct {
		host     string
		expected string
	}{
		"single host": {
			host:     "http://localhost:9200",
			expected: "http://localhost:9200",
		},
		"single host with path": {
			host:     "https://es.example.com:9243//prefix",
			expected: "https://es.example.com:9243/prefix",
		},
		"query is dropped": {
			host:     "https://es.example.com:9243?x=1",
			expected: "https://es.example.com:9243",
		},
		"multiple hosts": {
			host:     "https://es1:9200, https://es2:9200",
			expected: "https://es1:9200,https://es2:9200",
		},
		"encoded comma in path": {
			host:     "https://es.example.com:9243/tenant%2Cblue",
			expected: "https://es.example.com:9243/tenant%2Cblue",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := buildFleetServerConnStr(fleetServerConfig{Elasticsearch: elasticsearchConfig{Host: tc.host}})
			require.NoError(t, err)
			require.Equal(t, tc.expected, got)
		})
	}
}

func TestBuildEnrollArgsMultipleHosts(t *testing.T) {
	args, err := buildEnrollArgs(setupConfig{
		FleetServer: fleetServerConfig{
			Enable: true,
			Elasticsearch: elasticsearchConfig{
				Host:         "https://es1:9200,https://es2:9200",
				ServiceToken: "token-val",
			},
		},
	}, "", "")
	require.NoError(t, err)
	require.Contains(t, args, "https://es1:9200,https://es2:9200")
}

func TestGetBootstrapFleetServerURL(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg      fleetServerConfig
		expected string
	}{
		"defaults": {
			cfg:      fleetServerConfig{Enable: true},
			expected: "https://localhost:8221",
		},
		"insecure http": {
			cfg:      fleetServerConfig{Enable: true, InsecureHTTP: true},
			expected: "http://localhost:8221",
		},
		"custom external host and port do not change the internal endpoint": {
			cfg:      fleetServerConfig{Enable: true, Host: "0.0.0.0", Port: "8420"},
			expected: "https://localhost:8221",
		},
		"insecure http with a certificate still serves TLS": {
			// enrollCmd.prepareFleetTLS only drops to plain HTTP when no certificate is given.
			cfg:      fleetServerConfig{Enable: true, InsecureHTTP: true, Cert: "/tmp/cert.pem", CertKey: "/tmp/key.pem"},
			expected: "https://localhost:8221",
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.expected, getBootstrapFleetServerURL(tc.cfg))
		})
	}
}

func TestKibanaFetchPolicy(t *testing.T) {
	tests := []struct {
		name   string
		cfg    setupConfig
		server func(t *testing.T) *httptest.Server
		policy *kibanaPolicy
	}{{
		name: "found by name lookup",
		cfg: setupConfig{
			Fleet: fleetConfig{
				TokenPolicyName: "test-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !r.URL.Query().Has("kuery") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if kuery := r.URL.Query().Get("kuery"); kuery != `name: "test-policy"` {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte(`{"items":[{
				    "id": "test-id",
				    "name": "test-policy",
				    "status": "active",
				    "is_default": false,
				    "is_default_fleet_server": false
				    }]}`))
				require.NoError(t, err)
			}))
			return server
		},
		policy: &kibanaPolicy{
			Name:                 "test-policy",
			IsDefault:            false,
			IsDefaultFleetServer: false,
		},
	}, {
		name: "found  by is_default flag",
		cfg: setupConfig{
			Fleet: fleetConfig{
				TokenPolicyName: "test-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !r.URL.Query().Has("kuery") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch r.URL.Query().Get("kuery") {
				case `name: "test-policy"`:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(`{"items": []}`))
					require.NoError(t, err)
				case "is_default: true":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(`{"items":[{
				    "id": "test-id",
				    "name": "other name",
				    "status": "active",
				    "is_default": true,
				    "is_default_fleet_server": false
				    }]}`))
					require.NoError(t, err)
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			return server
		},
		policy: &kibanaPolicy{
			Name:                 "other name",
			IsDefault:            true,
			IsDefaultFleetServer: false,
		},
	}, {
		name: "not found",
		cfg: setupConfig{
			Fleet: fleetConfig{
				TokenPolicyName: "test-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte(`{"items": []}`))
				require.NoError(t, err)
			}))
			return server
		},
		policy: nil,
	}, {
		name: "found fleet-server policy by id",
		cfg: setupConfig{
			FleetServer: fleetServerConfig{
				Enable:   true,
				PolicyID: "test-server-policy-id",
			},
			Fleet: fleetConfig{
				TokenPolicyName: "test-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/fleet/agent_policies/test-server-policy-id" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte(`{"item":{
				    "id": "test-server-policy-id",
				    "name": "test-server-policy",
				    "status": "active",
				    "is_default": false,
				    "is_default_fleet_server": false
				    }}`))
				require.NoError(t, err)
			}))
			return server
		},
		policy: &kibanaPolicy{
			Name:                 "test-server-policy",
			IsDefault:            false,
			IsDefaultFleetServer: false,
		},
	}, {
		name: "found fleet-server policy by name",
		cfg: setupConfig{
			FleetServer: fleetServerConfig{
				Enable:   true,
				PolicyID: "test-server-policy-id",
			},
			Fleet: fleetConfig{
				TokenPolicyName: "test-server-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/fleet/agent_policies/test-server-policy-id" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotFound)
					_, err := w.Write([]byte(`{"statusCode": 404, "error": "NotFound", "message": "not found"}`))
					require.NoError(t, err)
					return
				}
				if !r.URL.Query().Has("kuery") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch r.URL.Query().Get("kuery") {
				case `name: "test-server-policy"`:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(`{"items":[{
				    "id": "test-server-policy-id",
				    "name": "test-server-policy",
				    "status": "active",
				    "is_default": false,
				    "is_default_fleet_server": false
				    }]}`))
					require.NoError(t, err)
				default:
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}))
			return server
		},
		policy: &kibanaPolicy{
			Name:                 "test-server-policy",
			IsDefault:            false,
			IsDefaultFleetServer: false,
		},
	}, {
		name: "found fleet-server policy by is_default_fleet_server flag",
		cfg: setupConfig{
			FleetServer: fleetServerConfig{
				Enable:   true,
				PolicyID: "test-server-policy-id",
			},
			Fleet: fleetConfig{
				TokenPolicyName: "test-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/fleet/agent_policies/test-server-policy-id" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotFound)
					_, err := w.Write([]byte(`{"statusCode": 404, "error": "NotFound", "message": "not found"}`))
					require.NoError(t, err)
					return
				}
				if !r.URL.Query().Has("kuery") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				switch r.URL.Query().Get("kuery") {
				case `name: "test-policy"`:
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(`{"items":[]}`))
					require.NoError(t, err)
				case "is_default_fleet_server: true":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(`{"items":[{
				    "id": "test-server-policy-id",
				    "name": "test-server-policy",
				    "status": "active",
				    "is_default": false,
				    "is_default_fleet_server": true
				    }]}`))
					require.NoError(t, err)
				default:
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}))
			return server
		},
		policy: &kibanaPolicy{
			Name:                 "test-server-policy",
			IsDefault:            false,
			IsDefaultFleetServer: true,
		},
	}, {
		name: "fleet-server policy not found",
		cfg: setupConfig{
			FleetServer: fleetServerConfig{
				Enable:   true,
				PolicyID: "test-server-policy-id",
			},
			Fleet: fleetConfig{
				TokenPolicyName: "test-policy",
			},
			Kibana: kibanaConfig{
				RetryMaxCount:      1,
				RetrySleepDuration: 10 * time.Millisecond,
			},
		},
		server: func(t *testing.T) *httptest.Server {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/fleet/agent_policies/test-server-policy-id" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotFound)
					_, err := w.Write([]byte(`{"statusCode": 404, "error": "NotFound", "message": "not found"}`))
					require.NoError(t, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte(`{"items":[]}`))
				require.NoError(t, err)
			}))
			return server
		},
		policy: nil,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := tc.server(t)
			defer server.Close()

			client := &kibana.Client{
				Connection: kibana.Connection{
					URL:  server.URL,
					HTTP: server.Client(),
				},
			}

			streams, _, _, _ := cli.NewTestingIOStreams()
			policy, err := kibanaFetchPolicy(tc.cfg, client, streams)
			if tc.policy != nil {
				require.NoError(t, err)
				require.NotNil(t, policy)
				require.Equal(t, tc.policy.Name, policy.Name)
				require.Equal(t, tc.policy.IsDefault, policy.IsDefault)
				require.Equal(t, tc.policy.IsDefaultFleetServer, policy.IsDefaultFleetServer)
			} else {
				require.Nil(t, policy)
				require.Error(t, err)
			}
		})
	}
}

func TestKibanaFetchToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/fleet/enrollment_api_keys/test-key" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, err := w.Write([]byte(`{"item":{
			    "id": "test-key",
			    "name": "Default (73b9d7da-a8d4-4554-9fc3-7be9bd13e85b)",
			    "active": true,
			    "policy_id": "test-policy-id",
			    "api_key": "key-value"
			}}`))
			require.NoError(t, err)
			require.NoError(t, err)
			return
		}
		if !r.URL.Query().Has("kuery") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("kuery") != `active: true and policy_id: "test-policy-id"` {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(`{"items":[{
		    "id": "test-key",
		    "name": "Default (73b9d7da-a8d4-4554-9fc3-7be9bd13e85b)",
		    "active": true,
		    "policy_id": "test-policy-id"
		}, {
		    "id": "test-key",
		    "name": "other test key",
		    "active": true,
		    "policy_id": "test-policy-id"
		}],
		"perPage": 10000,
		"page": 1,
		"total": 2}`))
		require.NoError(t, err)
	}))
	defer server.Close()

	cfg := setupConfig{
		Kibana: kibanaConfig{
			RetryMaxCount:      1,
			RetrySleepDuration: 10 * time.Millisecond,
		},
	}

	client := &kibana.Client{
		Connection: kibana.Connection{
			URL:  server.URL,
			HTTP: server.Client(),
		},
	}
	streams, _, _, _ := cli.NewTestingIOStreams()

	t.Run("succeeds", func(t *testing.T) {
		policy := &kibanaPolicy{
			ID:   "test-policy-id",
			Name: "test policy",
		}
		tokenName := "Default"

		token, err := kibanaFetchToken(cfg, client, policy, streams, tokenName)
		require.NoError(t, err)
		require.Equal(t, "key-value", token)
	})
	t.Run("fetch api keys return no matches", func(t *testing.T) {
		policy := &kibanaPolicy{
			ID:   "bad-policy-id",
			Name: "bad policy",
		}
		tokenName := "Default"

		token, err := kibanaFetchToken(cfg, client, policy, streams, tokenName)
		require.Error(t, err)
		require.Empty(t, token)
	})
}

func TestContainerLoggingCfgOverrides(t *testing.T) {
	tests := []struct {
		name              string
		logsPath          string
		eventsToStderr    string
		wantToFiles       bool
		wantToStderr      bool
		wantEventToFiles  bool
		wantEventToStderr bool
	}{
		{
			name:              "without custom logs path",
			eventsToStderr:    "true",
			wantToFiles:       false,
			wantToStderr:      true,
			wantEventToFiles:  false,
			wantEventToStderr: true,
		},
		{
			name:              "with custom logs path",
			logsPath:          t.TempDir(),
			wantToFiles:       true,
			wantToStderr:      false,
			wantEventToFiles:  true,
			wantEventToStderr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("LOGS_PATH", tt.logsPath)
			t.Setenv("EVENTS_TO_STDERR", tt.eventsToStderr)

			rawCfg := config.MustNewConfigFrom(map[string]any{})
			require.NoError(t, containerLoggingCfgOverrides(rawCfg))

			cfg, err := configuration.NewFromConfig(rawCfg)
			require.NoError(t, err)
			require.Equal(t, tt.wantToFiles, cfg.Settings.LoggingConfig.ToFiles)
			require.Equal(t, tt.wantToStderr, cfg.Settings.LoggingConfig.ToStderr)
			require.Equal(t, tt.wantEventToFiles, cfg.Settings.EventLoggingConfig.ToFiles)
			require.Equal(t, tt.wantEventToStderr, cfg.Settings.EventLoggingConfig.ToStderr)
		})
	}
}

// Regression test for #13810: ensure env vars override fleet.enc for certs
func TestContainerEnvOverridesFleetTLSPaths(t *testing.T) {
	_, childPair, err := certutil.NewRSARootAndChildCerts()
	require.NoError(t, err)
	certDir := t.TempDir()
	envCertPath := filepath.Join(certDir, "tls.crt")
	envKeyPath := filepath.Join(certDir, "tls.key")
	require.NoError(t, os.WriteFile(envCertPath, childPair.Cert, 0o644))
	require.NoError(t, os.WriteFile(envKeyPath, childPair.Key, 0o600))

	t.Setenv("ELASTIC_AGENT_CERT", envCertPath)
	t.Setenv("ELASTIC_AGENT_CERT_KEY", envKeyPath)

	pathstest.SetConfig(t, t.TempDir())

	ctx := t.Context()
	require.NoError(t, secret.CreateAgentSecret(ctx, vault.WithUnprivileged(true)))
	require.NoError(t, os.WriteFile(paths.ConfigFile(), []byte("fleet:\n  enabled: true\n"), 0o644))

	store, err := storage.NewEncryptedDiskStore(ctx, paths.AgentConfigFile())
	require.NoError(t, err)
	require.NoError(t, store.Save(strings.NewReader(`fleet:
  ssl:
    certificate: "/nonexistent/tls.crt"
    key: "/nonexistent/tls.key"`)))

	_, err = shouldFleetEnroll(setupConfig{Fleet: fleetConfig{Enroll: true}})
	require.NotErrorIs(t, err, fs.ErrNotExist, "unpack must not try to open stale stored TLS path")

	reloader, err := configuration.NewConfigReloader(ctx, nil, containerCfgOverrides)
	require.NoError(t, err)
	loaded := reloader.Configuration()
	require.Equal(t, envCertPath, loaded.Fleet.Client.Transport.TLS.Certificate.Certificate)
	require.Equal(t, envKeyPath, loaded.Fleet.Client.Transport.TLS.Certificate.Key)
}

// Regression test for #15408: FLEET_CA/KIBANA_CA/ELASTICSEARCH_CA overrides fleet.enc CA
func TestContainerEnvOverridesFleetCA(t *testing.T) {
	rootPair, _, err := certutil.NewRSARootAndChildCerts()
	require.NoError(t, err)
	certDir := t.TempDir()
	envFleetCAPath := filepath.Join(certDir, "fleet-ca.crt")
	require.NoError(t, os.WriteFile(envFleetCAPath, rootPair.Cert, 0o644))
	storedCAPath := filepath.Join(certDir, "stored-ca.crt")
	require.NoError(t, os.WriteFile(storedCAPath, rootPair.Cert, 0o644))
	kibanaCAPath := filepath.Join(certDir, "kibana-ca.crt")
	require.NoError(t, os.WriteFile(kibanaCAPath, rootPair.Cert, 0o644))
	esCAPath := filepath.Join(certDir, "es-ca.crt")
	require.NoError(t, os.WriteFile(esCAPath, rootPair.Cert, 0o644))

	pathstest.SetConfig(t, t.TempDir())
	for _, key := range []string{"FLEET_CA", "KIBANA_CA", "ELASTICSEARCH_CA"} {
		if orig, ok := os.LookupEnv(key); ok {
			t.Cleanup(func() { os.Setenv(key, orig) })
		} else {
			t.Cleanup(func() { os.Unsetenv(key) })
		}
		os.Unsetenv(key)
	}

	ctx := t.Context()
	require.NoError(t, secret.CreateAgentSecret(ctx, vault.WithUnprivileged(true)))
	require.NoError(t, os.WriteFile(paths.ConfigFile(), []byte("fleet:\n  enabled: true\n"), 0o644))
	store, err := storage.NewEncryptedDiskStore(ctx, paths.AgentConfigFile())
	require.NoError(t, err)

	cases := []struct {
		name       string
		env        map[string]string
		fleetEncCA string
		wantCAs    []string
		wantErr    bool
	}{
		{
			name:       "valid fleet.enc CAs with no overrides",
			fleetEncCA: storedCAPath,
			wantCAs:    []string{storedCAPath},
		},
		{
			name:       "invalid fleet.enc CAs with no overrides",
			fleetEncCA: "/nonexistent/ca.crt",
			wantErr:    true,
		},
		{
			name:       "set FLEET_CA should override valid fleet.enc CA",
			fleetEncCA: storedCAPath,
			env:        map[string]string{"FLEET_CA": envFleetCAPath},
			wantCAs:    []string{envFleetCAPath},
		},
		{
			name:       "set FLEET_CA should override invalid fleet.enc CA",
			fleetEncCA: "/nonexistent/ca.crt",
			env:        map[string]string{"FLEET_CA": envFleetCAPath},
			wantCAs:    []string{envFleetCAPath},
		},
		{
			name:       "explicitly empty FLEET_CA should override valid fleet.enc",
			fleetEncCA: storedCAPath,
			env:        map[string]string{"FLEET_CA": ""},
			wantCAs:    []string{},
		},
		{
			name:       "explicitly empty FLEET_CA should override invalid fleet.enc",
			fleetEncCA: "/nonexistent/ca.crt",
			env:        map[string]string{"FLEET_CA": ""},
			wantCAs:    []string{},
		},
		{
			name:       "KIBANA_CA should override fleet.enc CAs when FLEET_CA is unset",
			fleetEncCA: "/nonexistent/ca.crt",
			env:        map[string]string{"KIBANA_CA": kibanaCAPath},
			wantCAs:    []string{kibanaCAPath},
		},
		{
			name:       "ELASTICSEARCH_CA should override fleet.enc CAs when FLEET_CA and KIBANA_CA are unset",
			fleetEncCA: "/nonexistent/ca.crt",
			env:        map[string]string{"ELASTICSEARCH_CA": esCAPath},
			wantCAs:    []string{esCAPath},
		},
		{
			name:       "explicitly empty FLEET_CA should take precedence over set KIBANA_CA and ELASTICSEARCH_CA",
			fleetEncCA: "/nonexistent/ca.crt",
			env:        map[string]string{"FLEET_CA": "", "KIBANA_CA": kibanaCAPath, "ELASTICSEARCH_CA": esCAPath},
			wantCAs:    []string{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, store.Save(strings.NewReader(fmt.Sprintf(`fleet:
  ssl:
    certificate_authorities:
      - %q`, tc.fleetEncCA))))
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			_, err := shouldFleetEnroll(setupConfig{Fleet: fleetConfig{Enroll: true}})
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				reloader, err := configuration.NewConfigReloader(ctx, nil, containerCfgOverrides)
				require.NoError(t, err)
				loaded := reloader.Configuration()
				require.Equal(t, tc.wantCAs, loaded.Fleet.Client.Transport.TLS.CAs)
			}
		})
	}
}

func TestContainerBrowserCAOverrides(t *testing.T) {
	tests := []struct {
		name         string
		configured   []string
		env          map[string]string
		wantCAs      []string
		wantReload   bool
		wantInterval time.Duration
	}{
		{
			name:       "no CA by default",
			wantReload: true,
		},
		{
			name:       "configured paths without ELASTIC_AGENT_BROWSER_CA",
			configured: []string{"/etc/cas/configured.pem"},
			wantCAs:    []string{"/etc/cas/configured.pem"},
			wantReload: true,
		},
		{
			name:       "ELASTIC_AGENT_BROWSER_CA replaces configured paths",
			configured: []string{"/etc/cas/configured.pem"},
			env:        map[string]string{"ELASTIC_AGENT_BROWSER_CA": "/etc/cas/a.pem, /etc/cas/more"},
			wantCAs:    []string{"/etc/cas/a.pem", "/etc/cas/more"},
			wantReload: true,
		},
		{
			name:       "an empty ELASTIC_AGENT_BROWSER_CA clears configured paths",
			configured: []string{"/etc/cas/configured.pem"},
			env:        map[string]string{"ELASTIC_AGENT_BROWSER_CA": ""},
			wantReload: true,
		},
		{
			name:         "a reload interval",
			env:          map[string]string{"ELASTIC_AGENT_BROWSER_CA_RELOAD_INTERVAL": "2m"},
			wantReload:   true,
			wantInterval: 2 * time.Minute,
		},
		{
			name:         "a subsecond interval is passed to the browser watcher for clamping",
			env:          map[string]string{"ELASTIC_AGENT_BROWSER_CA_RELOAD_INTERVAL": "1ns"},
			wantReload:   true,
			wantInterval: time.Nanosecond,
		},
		{
			name:       "a zero reload interval disables reloading",
			env:        map[string]string{"ELASTIC_AGENT_BROWSER_CA_RELOAD_INTERVAL": "0"},
			wantReload: false,
		},
		{
			name:       "an invalid reload interval keeps the default",
			env:        map[string]string{"ELASTIC_AGENT_BROWSER_CA_RELOAD_INTERVAL": "soon"},
			wantReload: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			raw := map[string]any{}
			if tc.configured != nil {
				raw["agent.synthetics.browser.certificate_authorities"] = tc.configured
			}
			rawCfg := config.MustNewConfigFrom(raw)
			require.NoError(t, containerCfgOverrides(rawCfg))

			cfg, err := configuration.NewFromConfig(rawCfg)
			require.NoError(t, err)
			var browser browserca.Config
			if cfg.Settings.Synthetics != nil {
				browser = cfg.Settings.Synthetics.Browser
			}
			require.ElementsMatch(t, tc.wantCAs, browser.CertificateAuthorities, "certificate authorities")
			require.Equal(t, tc.wantReload, browser.CertificateReload.IsEnabled(), "certificate reload enabled")
			require.Equal(t, tc.wantInterval, browser.CertificateReload.ReloadInterval, "certificate reload interval")
		})
	}
}

// Regression test for #17357: ensure env vars override fleet.enc for Fleet Server TLS
func TestContainerEnvOverridesFleetServerTLS(t *testing.T) {
	rootPair, _, err := certutil.NewRSARootAndChildCerts()
	require.NoError(t, err)
	envCAPath := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(envCAPath, rootPair.Cert, 0o644))

	pathstest.SetConfig(t, t.TempDir())
	t.Setenv("FLEET_SERVER_ENABLE", "1")
	for _, key := range []string{"FLEET_SERVER_CERT", "FLEET_SERVER_CERT_KEY", "FLEET_SERVER_CERT_KEY_PASSPHRASE", "FLEET_SERVER_CLIENT_AUTH", "FLEET_CA"} {
		if orig, ok := os.LookupEnv(key); ok {
			t.Cleanup(func() { os.Setenv(key, orig) })
		} else {
			t.Cleanup(func() { os.Unsetenv(key) })
		}
		os.Unsetenv(key)
	}

	ctx := t.Context()
	require.NoError(t, secret.CreateAgentSecret(ctx, vault.WithUnprivileged(true)))
	require.NoError(t, os.WriteFile(paths.ConfigFile(), []byte("fleet:\n  enabled: true\n"), 0o644))
	store, err := storage.NewEncryptedDiskStore(ctx, paths.AgentConfigFile())
	require.NoError(t, err)

	cases := []struct {
		name           string
		env            map[string]string
		wantCert       string
		wantKey        string
		wantPassphrase string
		wantCAs        []string
		wantClientAuth tlscommon.TLSClientAuth
	}{
		{ //nolint:gosec // G101: test
			name:           "no Fleet Server TLS env vars keeps fleet.enc values",
			env:            map[string]string{},
			wantCert:       "/stored-server.crt",
			wantKey:        "/stored-server.key",
			wantPassphrase: "/stored-passphrase",
			wantCAs:        []string{"/stored-a.crt", "/stored-b.crt"},
			wantClientAuth: tlscommon.TLSClientAuthRequired,
		},
		{ //nolint:gosec // G101: test
			name:           "explicitly empty FLEET_CA clears fleet.enc CAs",
			env:            map[string]string{"FLEET_CA": ""},
			wantCert:       "/stored-server.crt",
			wantKey:        "/stored-server.key",
			wantPassphrase: "/stored-passphrase",
			wantCAs:        []string{},
			wantClientAuth: tlscommon.TLSClientAuthRequired,
		},
		{ //nolint:gosec // G101: test
			name: "env overrides all fleet.server.ssl values",
			env: map[string]string{ //nolint:gosec // G101: test
				"FLEET_SERVER_CERT":                "/env-server.crt",
				"FLEET_SERVER_CERT_KEY":            "/env-server.key",
				"FLEET_SERVER_CERT_KEY_PASSPHRASE": "/env-passphrase",
				"FLEET_SERVER_CLIENT_AUTH":         "optional",
				"FLEET_CA":                         envCAPath,
			},
			wantCert:       "/env-server.crt",
			wantKey:        "/env-server.key",
			wantPassphrase: "/env-passphrase",
			wantCAs:        []string{envCAPath},
			wantClientAuth: tlscommon.TLSClientAuthOptional,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, store.Save(strings.NewReader(`fleet:
  server:
    ssl:
      certificate: "/stored-server.crt"
      key: "/stored-server.key"
      key_passphrase_path: "/stored-passphrase"
      client_authentication: required
      certificate_authorities:
        - "/stored-a.crt"
        - "/stored-b.crt"`)))
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			reloader, err := configuration.NewConfigReloader(ctx, nil, containerCfgOverrides)
			require.NoError(t, err)
			serverTLS := reloader.Configuration().Fleet.Server.TLS
			require.Equal(t, tc.wantCert, serverTLS.Certificate.Certificate)
			require.Equal(t, tc.wantKey, serverTLS.Certificate.Key)
			require.Equal(t, tc.wantPassphrase, serverTLS.Certificate.PassphrasePath)
			require.Equal(t, tc.wantCAs, serverTLS.CAs)
			require.Equal(t, tc.wantClientAuth, *serverTLS.ClientAuth)
		})
	}
}
