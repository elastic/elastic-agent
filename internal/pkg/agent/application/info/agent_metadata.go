// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package info

import (
	"context"
	"fmt"
	"strings"

	"github.com/elastic/elastic-agent/pkg/ecsmeta"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	"github.com/elastic/elastic-agent/internal/pkg/hostinfo"
	"github.com/elastic/elastic-agent/internal/pkg/release"
	"github.com/elastic/elastic-agent/pkg/features"

	"github.com/elastic/go-sysinfo/types"
)

// Metadata loads metadata from disk, with the host information from hostInfo.
func Metadata(ctx context.Context, hostInfo hostinfo.Source) (*ecsmeta.ECSMeta, error) {
	agentInfo, err := NewAgentInfo(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("failed to create new agent info: %w", err)
	}

	host, err := hostInfo.Get(ctx)
	if err != nil {
		return nil, errors.New(err, "failed to gather host metadata")
	}

	return NewECSMetadata(agentInfo, host), nil
}

// NewECSMetadata returns the ECS compliant metadata of agent running on host.
func NewECSMetadata(agent Agent, host hostinfo.Info) *ecsmeta.ECSMeta {
	return &ecsmeta.ECSMeta{
		Elastic: &ecsmeta.ElasticECSMeta{
			Agent: &ecsmeta.AgentECSMeta{
				ID:            agent.AgentID(),
				Version:       release.Version(),
				Snapshot:      release.Snapshot(),
				Complete:      release.Complete(),
				BuildOriginal: release.Info().String(),
				// only upgradeable if running from Agent installer and running under the
				// control of the system supervisor (or built specifically with upgrading enabled)
				Upgradeable: release.Upgradeable() || (paths.RunningInstalled() && RunningUnderSupervisor()),
				// Uninstallable via the Fleet remote UNINSTALL action only when the
				// capability is enabled and the agent meets the preconditions to
				// execute it (see RemoteUninstallEligible). Older agents that don't
				// support UNINSTALL omit this flag, signaling Fleet Server to keep the
				// legacy unenroll behavior.
				Uninstallable: features.RemoteUninstall() && RemoteUninstallEligible(agent),
				LogLevel:      agent.GetLogLevelRuntime(),
				Unprivileged:  agent.Unprivileged(),
				FIPS:          release.FIPSDistribution(),
			},
		},
		Host: &ecsmeta.HostECSMeta{
			Arch:     host.Architecture,
			Hostname: host.Hostname,
			Name:     host.Name(),
			ID:       host.ID,
			IP:       host.IPs,
			MAC:      host.MACs,
			Memory:   host.MemoryTotal,
		},

		// Operating system
		OS: &ecsmeta.SystemECSMeta{
			Family:   host.OS.Family,
			Kernel:   host.KernelVersion,
			Platform: host.OS.Platform,
			Version:  host.OS.Version,
			Name:     host.OS.Name,
			FullName: getFullOSName(host.OS),
		},
	}
}

// RemoteUninstallEligible reports whether the agent meets the preconditions to
// execute a Fleet remote UNINSTALL action, independent of the
// agent.features.remote_uninstall.enabled flag. It mirrors Coordinator.Uninstall's
// requirements so the agent never advertises support it cannot honor (which would
// strand it in Fleet's pending-uninstall state):
//   - it must be installed and supervised, and privileged — an unprivileged
//     agent's service runs as a non-root user and cannot remove its own service.
//     Requiring RunningInstalled also excludes containers (not installed via the
//     install command);
//   - it must not run its own Fleet Server — the unenroll that starts the remote
//     uninstall stops the local Fleet Server, cutting off the agent's own check-in
//     endpoint so the follow-up UNINSTALL could never arrive.
func RemoteUninstallEligible(agent Agent) bool {
	return !agent.Unprivileged() &&
		paths.RunningInstalled() &&
		RunningUnderSupervisor() &&
		!agent.RunningFleetServer()
}

func getFullOSName(os types.OSInfo) string {
	var sb strings.Builder
	sb.WriteString(os.Name)
	if codeName := os.Codename; codeName != "" {
		sb.WriteString(" ")
		sb.WriteString(codeName)
	}

	if version := os.Version; version != "" {
		sb.WriteString("(")
		sb.WriteString(version)
		sb.WriteString(")")
	}

	return sb.String()
}
