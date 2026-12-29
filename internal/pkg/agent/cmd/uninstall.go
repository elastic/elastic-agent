// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/install"
	"github.com/elastic/elastic-agent/internal/pkg/cli"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/utils"
)

func newUninstallCommandWithArgs(_ []string, streams *cli.IOStreams) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Uninstall Elastic Agent from this system",
		Long: `This command uninstalls the Elastic Agent permanently from this system.  The system's service manager will no longer manage Elastic agent.

Unless -f is used this command will ask confirmation before performing removal.
`,
		Run: func(c *cobra.Command, _ []string) {
			if err := uninstallCmd(streams, c); err != nil {
				fmt.Fprintf(streams.Err, "Error: %v\n%s\n", err, troubleshootMessage)
				logExternal(fmt.Sprintf("%s uninstall failed: %s", paths.BinaryName, err))
				os.Exit(1)
			}
		},
	}

	cmd.Flags().BoolP("force", "f", false, "Force overwrite the current and do not prompt for confirmation")
	cmd.Flags().String("uninstall-token", "", "Uninstall token required for protected agent uninstall")
	cmd.Flags().Bool("skip-fleet-audit", false, "Skip fleet audit/unenroll")

	// Hidden: set by the agent when an uninstall is triggered by a Fleet
	// UNINSTALL action. The action is acknowledged to Fleet at the point of no
	// return by this (detached) uninstall process.
	cmd.Flags().String(coordinator.UninstallFleetAckActionIDFlag, "", "Fleet UNINSTALL action ID to acknowledge after uninstalling")
	_ = cmd.Flags().MarkHidden(coordinator.UninstallFleetAckActionIDFlag)

	// Hidden: forwarded by the agent when a Fleet UNINSTALL action targets an
	// agent installed into a non-default namespace (--develop or --namespace), so
	// the detached uninstaller removes that agent's service and paths rather than
	// the primary agent's.
	cmd.Flags().String(flagInstallNamespace, "", "Uninstall the Elastic Agent installed in this namespace")
	_ = cmd.Flags().MarkHidden(flagInstallNamespace)

	return cmd
}

func uninstallCmd(streams *cli.IOStreams, cmd *cobra.Command) error {
	var err error

	// Resolve the namespace before touching any namespace-dependent path (service
	// name, display name, Top()) so we operate on the intended installation when
	// it lives in a non-default namespace.
	if namespace, _ := cmd.Flags().GetString(flagInstallNamespace); namespace != "" {
		paths.SetInstallNamespace(namespace)
	}

	isAdmin, err := utils.HasRoot()
	if err != nil {
		return fmt.Errorf("unable to perform command while checking for administrator rights, %w", err)
	}
	if !isAdmin {
		return fmt.Errorf("unable to perform command, not executed with %s permissions", utils.PermissionUser)
	}
	status, reason := install.Status(paths.Top())
	if status == install.NotInstalled {
		return fmt.Errorf("not installed")
	}
	if status == install.Installed && !paths.RunningInstalled() {
		const msg = "can only be uninstalled by executing the installed Elastic Agent"
		if executable := install.UninstallExecutablePath(); executable != "" {
			return fmt.Errorf("%s at: %s", msg, executable)
		}
		return errors.New(msg)
	}

	force, _ := cmd.Flags().GetBool("force")
	uninstallToken, _ := cmd.Flags().GetString("uninstall-token")
	skipFleetAudit, _ := cmd.Flags().GetBool("skip-fleet-audit")
	fleetAckActionID, _ := cmd.Flags().GetString(coordinator.UninstallFleetAckActionIDFlag)
	if status == install.Broken {
		if !force {
			fmt.Fprintf(streams.Out, "%s is installed but currently broken: %s\n", paths.ServiceDisplayName(), reason)
			confirm, err := cli.Confirm(fmt.Sprintf("Continuing will uninstall the broken %s at %s. Do you want to continue?", paths.ServiceDisplayName(), paths.Top()), true)
			if err != nil {
				return fmt.Errorf("problem reading prompt response")
			}
			if !confirm {
				return fmt.Errorf("uninstall was cancelled by the user")
			}
		}
	} else {
		if !force {
			confirm, err := cli.Confirm(fmt.Sprintf("%s will be uninstalled from your system at %s. Do you want to continue?", paths.ServiceDisplayName(), paths.Top()), true)
			if err != nil {
				return fmt.Errorf("problem reading prompt response")
			}
			if !confirm {
				return fmt.Errorf("uninstall was cancelled by the user")
			}
		}
	}

	progBar := install.CreateAndStartNewSpinner(streams.Out, fmt.Sprintf("Uninstalling %s...", paths.ServiceDisplayName()))

	log, logBuff := logger.NewInMemory("uninstall", logp.ConsoleEncoderConfig())
	defer func() {
		if err == nil {
			return
		}
		fmt.Fprintf(os.Stderr, "Error uninstalling. Printing logs\n")
		fmt.Fprint(os.Stderr, logBuff.String())
	}()

	err = install.Uninstall(cmd.Context(), paths.ConfigFile(), paths.Top(), uninstallToken, log, progBar, skipFleetAudit, fleetAckActionID)
	if err != nil {
		progBar.Describe("Failed to uninstall agent")
		return fmt.Errorf("error uninstalling agent: %w", err)
	} else {
		progBar.Describe("Done")
	}
	_ = progBar.Finish()
	_ = progBar.Exit()
	fmt.Fprintf(streams.Out, "\n%s has been uninstalled.\n", paths.ServiceDisplayName())

	_ = install.RemovePath(log, paths.Top())
	return nil
}
