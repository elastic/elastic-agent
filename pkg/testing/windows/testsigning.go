// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package windows

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/elastic/elastic-agent/pkg/testing/common"
	"github.com/elastic/elastic-agent/pkg/testing/ssh"
)

var (
	// testSigningCommandTimeout is how long the commands that configure and check test signing can take.
	testSigningCommandTimeout = time.Minute

	// testSigningRestartTimeout is how long the host has to come back after it is asked to restart.
	testSigningRestartTimeout = 10 * time.Minute

	// testSigningReconnectTimeout is how long one attempt to connect to the host after the restart can take.
	testSigningReconnectTimeout = time.Minute

	// testSigningPollInterval is the time between the attempts to find out if the host restarted.
	testSigningPollInterval = 15 * time.Second

	// testSigningConfigured matches the output of bcdedit for a boot entry that has test signing enabled.
	testSigningConfigured = regexp.MustCompile(`(?im)^\s*testsigning\s+yes\s*$`)
)

// enableTestSigning turns on test signing in the host, and restarts it so that it is in effect.
//
// The Elastic Defend executables that the integration tests install are signed with a certificate whose
// root is not trusted by the Windows images that the tests run on, and Windows refuses to run them:
// "Windows cannot verify the digital signature for this file". The Windows hosts of the endpoint team run in
// test signing mode, which is what is turned on here. The setting is a boot configuration option, so it only
// takes effect after a restart.
//
// It always restarts the host, even if bcdedit already shows the option as enabled: the option shown by bcdedit
// is the configured one, not the one in effect, and an earlier attempt could have been interrupted before the
// restart.
func enableTestSigning(ctx context.Context, sshClient ssh.SSHClient, logger common.Logger) error {
	previousBoot, err := bootTime(ctx, sshClient)
	if err != nil {
		return fmt.Errorf("failed to get the boot time of the host: %w", err)
	}

	logger.Logf("Enabling test signing")
	setCtx, setCancel := context.WithTimeout(ctx, testSigningCommandTimeout)
	defer setCancel()
	stdOut, errOut, err := sshClient.Exec(setCtx, "bcdedit", []string{"/set", "testsigning", "on"}, nil)
	if err != nil {
		// A host with Secure Boot enabled refuses the change here.
		return fmt.Errorf("failed to enable test signing with bcdedit: %w (stdout: %s, stderr: %s)", err, stdOut, errOut)
	}
	if err := verifyTestSigningConfigured(setCtx, sshClient); err != nil {
		return err
	}

	logger.Logf("Restarting the host to apply test signing")
	restartCtx, restartCancel := context.WithTimeout(ctx, testSigningCommandTimeout)
	defer restartCancel()
	// A short delay lets the command return before the connection goes down. The arguments are joined with
	// spaces without any quoting, so none of them can have a space.
	stdOut, errOut, err = sshClient.Exec(restartCtx, "shutdown", []string{"/r", "/t", "5"}, nil)
	if err != nil {
		return fmt.Errorf("failed to restart the host: %w (stdout: %s, stderr: %s)", err, stdOut, errOut)
	}
	if err := waitForRestart(ctx, sshClient, logger, previousBoot); err != nil {
		return err
	}

	verifyCtx, verifyCancel := context.WithTimeout(ctx, testSigningCommandTimeout)
	defer verifyCancel()
	if err := verifyTestSigningConfigured(verifyCtx, sshClient); err != nil {
		return fmt.Errorf("test signing is not enabled after the restart: %w", err)
	}
	logger.Logf("Test signing is enabled")
	return nil
}

// waitForRestart reconnects to the host until it is a different boot than the one in previousBoot.
// Right after the host was asked to restart it is still reachable, so being able to connect is not enough.
func waitForRestart(ctx context.Context, sshClient ssh.SSHClient, logger common.Logger, previousBoot string) error {
	waitCtx, cancel := context.WithTimeout(ctx, testSigningRestartTimeout)
	defer cancel()

	for {
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("the host did not restart in %s: %w", testSigningRestartTimeout, waitCtx.Err())
		case <-time.After(testSigningPollInterval):
		}

		if err := sshClient.ReconnectWithTimeout(waitCtx, testSigningReconnectTimeout); err != nil {
			logger.Logf("Waiting for the host to restart: %s", err)
			continue
		}
		current, err := bootTime(waitCtx, sshClient)
		if err != nil {
			logger.Logf("Waiting for the host to restart: %s", err)
			continue
		}
		if current != previousBoot {
			logger.Logf("The host restarted")
			return nil
		}
		logger.Logf("Waiting for the host to restart: it is still the same boot")
	}
}

// verifyTestSigningConfigured checks that the boot configuration of the host has test signing enabled.
func verifyTestSigningConfigured(ctx context.Context, sshClient ssh.SSHClient) error {
	stdOut, errOut, err := sshClient.Exec(ctx, "bcdedit", []string{"/enum", "{current}"}, nil)
	if err != nil {
		return fmt.Errorf("failed to read the boot configuration with bcdedit: %w (stdout: %s, stderr: %s)", err, stdOut, errOut)
	}
	if !testSigningConfigured.Match(stdOut) {
		return fmt.Errorf("the boot configuration does not have test signing enabled: %s", strings.TrimSpace(string(stdOut)))
	}
	return nil
}

// bootTime returns the time the host was last started, which changes when it restarts.
func bootTime(ctx context.Context, sshClient ssh.SSHClient) (string, error) {
	stdOut, errOut, err := sshRunPowershell(ctx, sshClient,
		`"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')"`)
	if err != nil {
		return "", fmt.Errorf("%w (stdout: %s, stderr: %s)", err, stdOut, errOut)
	}
	boot := strings.TrimSpace(string(stdOut))
	if boot == "" {
		return "", fmt.Errorf("the host returned an empty boot time (stderr: %s)", errOut)
	}
	return boot, nil
}
