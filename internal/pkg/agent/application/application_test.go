// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package application

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/secret"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/agent/vault"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/testutils"
	"github.com/elastic/elastic-agent/internal/pkg/testutils/fipsutils"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/limits"
	"github.com/elastic/elastic-agent/pkg/utils"
)

func TestLoadConfig(t *testing.T) {
	validFleetEnc := `fleet:
  enabled: true
  kibana:
    host: demo
  access_api_key: "123"
agent:
  grpc:
    port: 6790`

	cases := []struct {
		name     string
		baseCfg  string
		fleetEnc string
		assert   func(t *testing.T, cfg *configuration.Configuration)
	}{
		{
			name:     "fleet enabled, fleet.enc merged",
			baseCfg:  "fleet:\n  enabled: true\n",
			fleetEnc: validFleetEnc,
			assert: func(t *testing.T, cfg *configuration.Configuration) {
				assert.True(t, cfg.Fleet.Enabled)
				assert.Equal(t, "123", cfg.Fleet.AccessAPIKey)
				assert.Equal(t, uint16(6790), cfg.Settings.GRPC.Port)
			},
		},
		{
			name:     "standalone ignores fleet.enc",
			baseCfg:  "fleet:\n  enabled: false\n",
			fleetEnc: validFleetEnc,
			assert: func(t *testing.T, cfg *configuration.Configuration) {
				assert.False(t, cfg.Fleet.Enabled)
				assert.Empty(t, cfg.Fleet.AccessAPIKey)
			},
		},
		{
			name: "overlapping agent.logging.level",
			baseCfg: `fleet:
  enabled: true
agent:
  logging:
    level: info
`,
			fleetEnc: `fleet:
  enabled: true
  kibana:
    host: demo
  access_api_key: "123"
agent:
  logging:
    level: debug`,
			assert: func(t *testing.T, cfg *configuration.Configuration) {
				assert.True(t, cfg.Fleet.Enabled)
				assert.Equal(t, logp.DebugLevel, cfg.Settings.LoggingConfig.Level)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origCfg := paths.Config()
			t.Cleanup(func() { paths.SetConfig(origCfg) })
			paths.SetConfig(t.TempDir())
			testutils.InitStorage(t)
			require.NoError(t, os.WriteFile(paths.ConfigFile(), []byte(tc.baseCfg), 0o644))

			if tc.fleetEnc != "" {
				store, err := storage.NewEncryptedDiskStore(t.Context(), paths.AgentConfigFile())
				require.NoError(t, err)
				require.NoError(t, store.Save(strings.NewReader(tc.fleetEnc)))
			}

			cfg, err := configuration.LoadConfig(t.Context(), nil)
			require.NoError(t, err)
			require.NotNil(t, cfg)
			tc.assert(t, cfg)
		})
	}
}

func TestLimitsLog(t *testing.T) {
	log, obs := loggertest.New("TestLimitsLog")
	ctx, cn := context.WithCancel(context.Background())
	defer cn()

	_, _, _, err := New(
		ctx,
		log,
		log,
		logp.DebugLevel,
		&info.AgentInfo{}, // info.AgentInfo
		nil,               // coordinator.ReExecManager
		nil,               // apm.Tracer
		true,              // testingMode
		time.Millisecond,  // fleetInitTimeout
		true,              // disable monitoring
		configuration.DefaultConfiguration(),
		nil,
	)
	require.NoError(t, err)

	old := limits.LimitsConfig{
		GoMaxProcs: 0,
	}
	new := limits.LimitsConfig{
		GoMaxProcs: 99,
	}

	// apply is also called inside `New`, however there is no log line because the config file
	// does not define `agent.limits.go_max_procs` and the default value does not change.
	// so, no callback, no log line.

	// now we trigger the log line
	err = limits.Apply(config.MustNewConfigFrom(`agent.limits.go_max_procs: 99`))
	require.NoError(t, err)

	expLogLine := fmt.Sprintf("agent limits have changed: %+v -> %+v", old, new)
	logs := obs.FilterMessageSnippet(expLogLine)
	require.Equalf(t, 1, logs.Len(), "expected one log message about limits change")
}

func TestApplicationStandaloneEncrypted(t *testing.T) {
	fipsutils.SkipIfFIPSOnly(t, "encrypted disk storage does not use NewGCMWithRandomNonce.")
	log, _ := loggertest.New("TestApplicationStandaloneEncrypted")

	pathstest.SetConfig(t, t.TempDir())
	err := os.WriteFile(paths.ConfigFile(), []byte(`agent:
  features:
    encrypted_config:
      enabled: true
  logging:
    level: debug`), 0640)
	require.NoError(t, err)

	t.Log("Ensure New encrypts config")
	cfg, err := configuration.LoadConfig(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = New(
		t.Context(),
		log,
		log,
		logp.DebugLevel,
		&info.AgentInfo{},
		nil,
		nil,
		false, // not in testing mode - we are testing fs interactions
		time.Second,
		true,
		cfg,
		nil,
	)
	require.NoError(t, err)

	encBytes, err := os.ReadFile(paths.AgentConfigFile())
	require.NoError(t, err)

	ymlBytes, err := os.ReadFile(paths.ConfigFile())
	require.NoError(t, err)
	require.EqualValues(t, storage.DefaultAgentEncryptedStandaloneConfig, ymlBytes, "unexpected contents in elastic-agent.yml")

	t.Log("Ensure New does not alter contents when no changes are made")
	cfg, err = configuration.LoadConfig(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = New(
		t.Context(),
		log,
		log,
		logp.DebugLevel,
		&info.AgentInfo{},
		nil,
		nil,
		false, // not in testing mode - we are testing fs interactions
		time.Second,
		true,
		cfg,
		nil,
	)
	require.NoError(t, err)
	encBytes2, err := os.ReadFile(paths.AgentConfigFile())
	require.NoError(t, err)
	require.EqualValues(t, encBytes, encBytes2, "fleet.enc contents have chagned")

	ymlBytes, err = os.ReadFile(paths.ConfigFile())
	require.NoError(t, err)
	require.EqualValues(t, storage.DefaultAgentEncryptedStandaloneConfig, ymlBytes, "unexpected contents in elastic-agent.yml")

	t.Log("Change elastic-agent.yml to have same contents with different structure, should not re-encrypt")
	err = os.WriteFile(paths.ConfigFile(), []byte(`agent:
  features:
    encrypted_config:
      enabled: true`), 0640)
	require.NoError(t, err)

	cfg, err = configuration.LoadConfig(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = New(
		t.Context(),
		log,
		log,
		logp.DebugLevel,
		&info.AgentInfo{},
		nil,
		nil,
		false, // not in testing mode - we are testing fs interactions
		time.Second,
		true,
		cfg,
		nil,
	)
	require.NoError(t, err)
	encBytes3, err := os.ReadFile(paths.AgentConfigFile())
	require.NoError(t, err)
	require.EqualValues(t, encBytes, encBytes3, "fleet.enc contents have chagned")

	ymlBytes, err = os.ReadFile(paths.ConfigFile())
	require.NoError(t, err)
	require.NotEqualValues(t, storage.DefaultAgentEncryptedStandaloneConfig, ymlBytes, "unexpected contents in elastic-agent.yml")

	t.Log("Ensure that setting encrypted_config to false works")
	err = os.WriteFile(paths.ConfigFile(), []byte(`agent:
  features:
    encrypted_config:
      enabled: false
  logging:
    level: debug`), 0640)
	require.NoError(t, err)

	cfg, err = configuration.LoadConfig(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = New(
		t.Context(),
		log,
		log,
		logp.DebugLevel,
		&info.AgentInfo{},
		nil,
		nil,
		false, // not in testing mode - we are testing fs interactions
		time.Second,
		true,
		cfg,
		nil,
	)
	require.NoError(t, err)
}

func TestHasEncryptedStandaloneConfigChanged(t *testing.T) {
	log, _ := loggertest.New("TestHasEncryptedStandaloneConfigChanged")
	tests := []struct {
		name     string
		contents []byte
		expect   bool
	}{{
		name:     "no change",
		contents: storage.DefaultAgentEncryptedStandaloneConfig,
		expect:   false,
	}, {
		name: "contents change",
		contents: []byte(`agent:
  features:
    encrypted_config:
      enabled: true
    fqdn:
      enabled: true
`),
		expect: true,
	}, {
		name:     "no file contents",
		contents: []byte{},
		expect:   true,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.yml")
			err := os.WriteFile(path, tt.contents, 0640)
			require.NoError(t, err)
			changed := hasEncryptedStandaloneConfigChanged(log, path)
			require.Equal(t, tt.expect, changed)
		})
	}
}

func TestApplicationStandaloneEncryptedWithFleetEnabled(t *testing.T) {
	fipsutils.SkipIfFIPSOnly(t, "encrypted disk storage does not use NewGCMWithRandomNonce.")
	log, _ := loggertest.New("TestApplicationStandaloneEncryptedWithFleetEnabled")

	pathstest.SetConfig(t, t.TempDir())

	err := os.WriteFile(paths.ConfigFile(), DefaultAgentFleetConfig, 0640)
	require.NoError(t, err)

	isRoot, err := utils.HasRoot()
	require.NoError(t, err)
	err = secret.CreateAgentSecret(t.Context(), vault.WithUnprivileged(!isRoot), vault.WithVaultPath(filepath.Join(paths.Config(), paths.DefaultAgentVaultPath)))
	require.NoError(t, err)
	encStore, err := storage.NewEncryptedDiskStore(t.Context(), filepath.Join(paths.Config(), paths.DefaultAgentFleetFile), storage.WithVaultPath(filepath.Join(paths.Config(), paths.DefaultAgentVaultPath)))
	require.NoError(t, err)
	err = encStore.Save(strings.NewReader(`fleet:
  enabled: true
  access_api_key: "exampleKey"
  host: https://localhost:8220`))
	require.NoError(t, err)

	cfg, err := configuration.LoadConfig(t.Context(), nil)
	require.NoError(t, err)
	_, _, _, err = New(
		t.Context(),
		log,
		log,
		logp.DebugLevel,
		&info.AgentInfo{},
		nil,
		nil,
		false, // not in testing mode - we are testing fs interactions
		time.Second,
		true,
		cfg,
		nil,
	)
	require.NoError(t, err)

	ymlBytes, err := os.ReadFile(paths.ConfigFile())
	require.NoError(t, err)
	require.EqualValues(t, DefaultAgentFleetConfig, ymlBytes, "unexpected contents in elastic-agent.yml")
}
<<<<<<< HEAD
=======

func loadTestConfig(t *testing.T) (startupCfg, cfg *configuration.Configuration) {
	t.Helper()

	reloader, err := configuration.NewConfigReloader(t.Context(), nil, nil)
	require.NoError(t, err)
	return reloader.StartupConfiguration(), reloader.Configuration()
}

// seedBuildLogs creates the log directory of a build under topDir whose only file was last written age ago.
func seedBuildLogs(t *testing.T, topDir, name string, age time.Duration) {
	t.Helper()
	dir := filepath.Join(paths.BuildLogsRoot(topDir), name)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	f := filepath.Join(dir, "elastic-agent-1.ndjson")
	require.NoError(t, os.WriteFile(f, []byte("x"), 0o600))
	ts := time.Now().Add(-age)
	require.NoError(t, os.Chtimes(f, ts, ts))
}

func TestCleanupOldBuildLogs(t *testing.T) {
	t.Run("keeps the running build and the latest inactive one", func(t *testing.T) {
		topDir := t.TempDir()
		// the running build is kept even though it was written the longest ago
		seedBuildLogs(t, topDir, "9.0.2-cccccc", 3*time.Hour)
		seedBuildLogs(t, topDir, "9.0.0-aaaaaa", 2*time.Hour)
		seedBuildLogs(t, topDir, "9.0.1-bbbbbb", time.Hour)

		log, _ := loggertest.New(t.Name())
		CleanupOldBuildLogs(t.Context(), log, topDir, "9.0.2-cccccc")

		root := paths.BuildLogsRoot(topDir)
		assert.DirExists(t, filepath.Join(root, "9.0.2-cccccc"))
		assert.DirExists(t, filepath.Join(root, "9.0.1-bbbbbb"))
		assert.NoDirExists(t, filepath.Join(root, "9.0.0-aaaaaa"))
	})

	t.Run("unversioned home keeps all logs", func(t *testing.T) {
		pathstest.SetVersionHome(t, false)
		topDir := t.TempDir()
		seedBuildLogs(t, topDir, "9.0.0-aaaaaa", 2*time.Hour)
		seedBuildLogs(t, topDir, "9.0.1-bbbbbb", time.Hour)

		log, _ := loggertest.New(t.Name())
		CleanupOldBuildLogs(t.Context(), log, topDir, "9.0.2-cccccc")

		assert.DirExists(t, filepath.Join(paths.BuildLogsRoot(topDir), "9.0.0-aaaaaa"))
		assert.DirExists(t, filepath.Join(paths.BuildLogsRoot(topDir), "9.0.1-bbbbbb"))
	})

	t.Run("stops when the context is done without reporting a failure", func(t *testing.T) {
		topDir := t.TempDir()
		seedBuildLogs(t, topDir, "9.0.2-cccccc", 3*time.Hour)
		seedBuildLogs(t, topDir, "9.0.0-aaaaaa", 2*time.Hour)
		seedBuildLogs(t, topDir, "9.0.1-bbbbbb", time.Hour)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		log, obs := loggertest.New(t.Name())
		CleanupOldBuildLogs(ctx, log, topDir, "9.0.2-cccccc")

		assert.DirExists(t, filepath.Join(paths.BuildLogsRoot(topDir), "9.0.0-aaaaaa"), "nothing is removed once the Agent stops")
		assert.Zero(t, obs.FilterLevelExact(zapcore.WarnLevel).Len(), "stopping is not a failure: %v", obs.All())
	})

	t.Run("reports a failure as a warning", func(t *testing.T) {
		topDir := t.TempDir()
		outside := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(paths.BuildLogsRoot(topDir), ".."), 0o755))
		if err := os.Symlink(outside, paths.BuildLogsRoot(topDir)); err != nil {
			t.Skipf("cannot create symbolic links: %s", err)
		}

		log, obs := loggertest.New(t.Name())
		CleanupOldBuildLogs(t.Context(), log, topDir, "9.0.2-cccccc")

		warnings := obs.FilterLevelExact(zapcore.WarnLevel).All()
		require.Len(t, warnings, 1, "logs: %v", obs.All())
		assert.Contains(t, warnings[0].Message, "Error cleaning build logs")
	})
}
>>>>>>> 1c9a1d7 (test: restore the global paths after each test (#18137))
