// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package info

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/go-sysinfo/types"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/hostinfo"
	"github.com/elastic/elastic-agent/internal/pkg/release"
	"github.com/elastic/elastic-agent/pkg/ecsmeta"
	"github.com/elastic/elastic-agent/pkg/features"
)

func TestNewECSMetadataAgent(t *testing.T) {
	agentInfo := new(AgentInfo)
	agentInfo.agentID = "fake-agent-id"
	agentInfo.logLevelPolicy = "trace"
	agentInfo.unprivileged = true

	metadata := NewECSMetadata(agentInfo, hostinfo.Info{})
	require.NotNil(t, metadata.Elastic, "metadata.Elastic must not be nil")
	require.NotNil(t, metadata.Elastic.Agent, "metadata.Elastic.Agent must not be nil")

	assert.Equal(t, agentInfo.agentID, metadata.Elastic.Agent.ID)
	assert.Equal(t, release.Version(), metadata.Elastic.Agent.Version)
	assert.Equal(t, release.Snapshot(), metadata.Elastic.Agent.Snapshot)
	assert.Equal(t, release.Complete(), metadata.Elastic.Agent.Complete)
	assert.Equal(t, release.Info().String(), metadata.Elastic.Agent.BuildOriginal)
	assert.Equal(t, release.Upgradeable() || (paths.RunningInstalled() && RunningUnderSupervisor()), metadata.Elastic.Agent.Upgradeable)
	assert.Equal(t, features.RemoteUninstall() && !agentInfo.unprivileged && paths.RunningInstalled() && RunningUnderSupervisor(), metadata.Elastic.Agent.Uninstallable)
	// An unprivileged agent can never be remotely uninstalled (its service runs as
	// a non-root user), so it must not advertise the capability regardless of the
	// install/supervisor state.
	if agentInfo.unprivileged {
		assert.False(t, metadata.Elastic.Agent.Uninstallable, "unprivileged agents must not advertise uninstallable")
	}
	assert.Equal(t, agentInfo.logLevelPolicy, metadata.Elastic.Agent.LogLevel)
	assert.Equal(t, agentInfo.unprivileged, metadata.Elastic.Agent.Unprivileged)
	assert.Equal(t, release.FIPSDistribution(), metadata.Elastic.Agent.FIPS)
}

func TestNewECSMetadataUninstallableFeatureFlagDisabled(t *testing.T) {
	// Disabling the remote_uninstall feature flag from Fleet must force
	// uninstallable=false regardless of the install/privilege/supervisor
	// preconditions, so Fleet keeps the legacy unenroll behavior for this agent.
	orig := features.RemoteUninstall()
	t.Cleanup(func() {
		require.NoError(t, features.Apply(config.MustNewConfigFrom(map[string]any{
			"agent.features.remote_uninstall.enabled": orig,
		})))
	})
	require.NoError(t, features.Apply(config.MustNewConfigFrom(map[string]any{
		"agent.features.remote_uninstall.enabled": false,
	})))

	agentInfo := new(AgentInfo)
	agentInfo.agentID = "fake-agent-id"

	metadata := NewECSMetadata(agentInfo, hostinfo.Info{})
	assert.False(t, metadata.Elastic.Agent.Uninstallable,
		"uninstallable must be false when the remote_uninstall feature flag is disabled")
}

func TestNewECSMetadataUninstallableFleetServer(t *testing.T) {
	// An agent running its own Fleet Server must not advertise the remote-uninstall
	// capability: the unenroll step would stop the local Fleet Server and strand
	// the agent, so Fleet must keep the legacy unenroll behavior for it.
	agentInfo := new(AgentInfo)
	agentInfo.agentID = "fake-agent-id"
	agentInfo.runningFleetServer = true

	metadata := NewECSMetadata(agentInfo, hostinfo.Info{})
	assert.False(t, metadata.Elastic.Agent.Uninstallable,
		"an agent running its own Fleet Server must not advertise uninstallable")
}

func TestNewECSMetadata(t *testing.T) {
	agentInfo := new(AgentInfo)
	agentInfo.agentID = "fake-agent-id"
	host := hostinfo.Info{
		Hostname:      "My-Host.Example.com",
		ID:            "host-id",
		Architecture:  "x86_64",
		KernelVersion: "6.8.0",
		IPs:           []string{"10.0.0.1"},
		MACs:          []string{"00:00:00:00:00:01"},
		OS: types.OSInfo{
			Family:   "debian",
			Platform: "ubuntu",
			Name:     "Ubuntu",
			Version:  "24.04",
			Codename: "noble",
		},
		MemoryTotal: 1024,
	}

	metadata := NewECSMetadata(agentInfo, host)

	assert.Equal(t, "fake-agent-id", metadata.Elastic.Agent.ID)
	assert.Equal(t, &ecsmeta.HostECSMeta{
		Arch:     "x86_64",
		Hostname: "My-Host.Example.com",
		Name:     "my-host.example.com", // host.name is always lower-case
		ID:       "host-id",
		IP:       []string{"10.0.0.1"},
		MAC:      []string{"00:00:00:00:00:01"},
		Memory:   1024,
	}, metadata.Host)
	assert.Equal(t, &ecsmeta.SystemECSMeta{
		Family:   "debian",
		Kernel:   "6.8.0",
		Platform: "ubuntu",
		Version:  "24.04",
		Name:     "Ubuntu",
		FullName: "Ubuntu noble(24.04)",
	}, metadata.OS)
}

func TestInstalledFlavor(t *testing.T) {
	t.Run("flavor recorded at install time", func(t *testing.T) {
		top := t.TempDir()
		pathstest.SetTop(t, top)
		require.NoError(t, os.WriteFile(filepath.Join(top, paths.FlavorFileName), []byte("servers\n"), 0o600))
		assert.Equal(t, "servers", installedFlavor())
	})

	t.Run("no flavor recorded defaults to basic", func(t *testing.T) {
		pathstest.SetTop(t, t.TempDir())
		assert.Equal(t, "basic", installedFlavor())
	})

	t.Run("empty flavor file defaults to basic", func(t *testing.T) {
		top := t.TempDir()
		pathstest.SetTop(t, top)
		require.NoError(t, os.WriteFile(filepath.Join(top, paths.FlavorFileName), []byte("\n"), 0o600))
		assert.Equal(t, "basic", installedFlavor())
	})
}
