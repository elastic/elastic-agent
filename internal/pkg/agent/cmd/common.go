// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cmd

import (
	"flag"
	"os"

	"github.com/spf13/cobra"

	// import logp flags
	_ "github.com/elastic/beats/v7/pkg/logp/configure"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/basecmd"
	"github.com/elastic/elastic-agent/internal/pkg/cli"
	"github.com/elastic/elastic-agent/version"
)

const (
	troubleshootMessage = "For help, please see our troubleshooting guide at https://www.elastic.co/docs/troubleshoot/ingest/fleet/common-problems"
)

// NewCommand returns the default command for the agent.
func NewCommand() *cobra.Command {
	return NewCommandWithArgs(os.Args, cli.NewIOStreams())
}

// NewCommandWithArgs returns a new agent with the flags and the subcommand.
func NewCommandWithArgs(args []string, streams *cli.IOStreams) *cobra.Command {
	cmd := &cobra.Command{
		Use: "elastic-agent [subcommand]",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Name() == "container" {
				// need to initialize container and try to chown agent-related paths
				// before tryContainerLoadPaths as this will try to read/write from
				// the agent state dir which might not have proper permissions when
				// running inside a container
				initContainer(streams)
			} else if envBool("ELASTIC_CONTAINER") {
				// other commands running in a container start without effective capabilities.
				// Subprocesses such as enroll lose the ambient capabilities raised by the
				// container subcommand because the agent binary has file capabilities
				// (setcap =p). They need to raise their own effective capabilities to access
				// the same files
				raiseProcessCapabilities(streams)
			}

			return tryContainerLoadPaths()
		},
	}

	// Init version information contained in package version file
	if isOtel := len(args) > 1 && args[1] == "otel"; !isOtel {
		err := version.InitVersionError()
		if err != nil {
			cmd.PrintErrf("Error initializing version information: %v\n", err)
		}
	}

	// path flags
	paths.SetupFlags()
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("path.home"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("path.home.unversioned"))
	// hidden used internally by container subcommand
	cmd.PersistentFlags().MarkHidden("path.home.unversioned") //nolint:errcheck // it's hidden
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("path.config"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("c"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("config"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("path.logs"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("path.downloads"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("path.socket"))

	// logging flags
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("v"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("e"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("d"))
	cmd.PersistentFlags().AddGoFlag(flag.CommandLine.Lookup("environment"))

	// sub-commands
	run := newRunCommandWithArgs(args, streams)
	cmd.AddCommand(basecmd.NewDefaultCommandsWithArgs(args, streams)...)
	cmd.AddCommand(run)

	cmd.AddCommand(newInstallCommandWithArgs(args, streams))
	cmd.AddCommand(newUninstallCommandWithArgs(args, streams))
	cmd.AddCommand(newUpgradeCommandWithArgs(args, streams))
	cmd.AddCommand(newEnrollCommandWithArgs(args, streams))
	cmd.AddCommand(newInspectCommandWithArgs(args, streams))
	cmd.AddCommand(newPrivilegedCommandWithArgs(args, streams))
	cmd.AddCommand(newUnprivilegedCommandWithArgs(args, streams))
	cmd.AddCommand(newWatchCommandWithArgs(args, streams))
	cmd.AddCommand(newContainerCommand(args, streams))
	cmd.AddCommand(newStatusCommand(args, streams))
	cmd.AddCommand(newDiagnosticsCommand(args, streams))
	cmd.AddCommand(newComponentCommandWithArgs(args, streams))
	cmd.AddCommand(newLogsCommandWithArgs(args, streams))
	cmd.AddCommand(newOtelCommandWithArgs(args, streams))
	cmd.AddCommand(newApplyFlavorCommandWithArgs(args, streams))

	// windows special hidden sub-commands (only added on Windows)
	reexec := newReExecWindowsCommand(args, streams)
	if reexec != nil {
		cmd.AddCommand(reexec)
	}
	windows := newWindowsCommandWithArgs(args, streams)
	if windows != nil {
		cmd.AddCommand(windows)
	}
	cmd.Run = run.Run
	cmd.RunE = run.RunE

	return cmd
}
