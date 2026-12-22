// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package ess

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/kibana"
	"github.com/elastic/beats/v7/pkg/testing/estools"
	"github.com/elastic/elastic-agent/pkg/control/v2/client"
	atesting "github.com/elastic/elastic-agent/pkg/testing"
	"github.com/elastic/elastic-agent/pkg/testing/define"
	"github.com/elastic/elastic-agent/pkg/testing/tools"
	"github.com/elastic/elastic-agent/pkg/testing/tools/check"
	"github.com/elastic/elastic-agent/pkg/testing/tools/fleettools"
	"github.com/elastic/elastic-agent/pkg/testing/tools/testcontext"
	"github.com/elastic/elastic-agent/pkg/version"
	"github.com/elastic/elastic-agent/testing/integration"
	"github.com/elastic/elastic-agent/testing/pgptest"
	"github.com/elastic/elastic-agent/testing/upgradetest"
)

const edrFlavor = "edr"

// TestEDRInstallRejectsServersFlavor verifies that an installation of the EDR flavor cannot be
// switched to another flavor at install time.
func TestEDRInstallRejectsServersFlavor(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.FleetEDR,
		Local: false, // requires Agent installation
		Sudo:  true,  // requires Agent installation
	})

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(5*time.Minute))
	defer cancel()

	fixture, err := define.NewFixtureFromLocalEDRBuild(t, define.Version())
	require.NoError(t, err)
	require.NoError(t, fixture.EnsurePrepared(ctx))

	versionInfo, err := fixture.ExecVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, edrFlavor, versionInfo.Binary.Flavor, "the build under test is not an EDR build")

	output, err := fixture.Install(ctx, &atesting.InstallOpts{
		NonInteractive: true,
		Force:          true,
		Privileged:     true,
		InstallServers: true,
	})
	require.Error(t, err, "the EDR build must not have the option to install the servers flavor, output: %s", output)
	assert.Contains(t, string(output), "unknown flag: --install-servers")
}

// TestEDRFlavorInstallAndUpgrade installs the EDR flavor of the Elastic Agent enrolled in Fleet,
// with the System and Elastic Defend integrations, verifies that all the inputs of both integrations
// work and then upgrades the agent to a new EDR build. The upgrade must only ever use the EDR
// artifact, and everything verified before the upgrade must still hold after it.
//
// It needs the EDR packages of the build under test, built with FLAVORS=edr (or FLAVORS=basic,edr),
// to be available next to the standard ones.
func TestEDRFlavorInstallAndUpgrade(t *testing.T) {
	info := define.Require(t, define.Requirements{
		Group: integration.FleetEDR,
		Stack: &define.Stack{},
		Local: false, // requires Agent installation
		Sudo:  true,  // requires Agent installation
		OS: []define.OS{
			{Type: define.Linux},
			{Type: define.Windows},
		},
	})

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(45*time.Minute))
	defer cancel()

	currentVersion, err := version.ParseVersion(define.Version())
	require.NoError(t, err)

	startFixture, err := define.NewFixtureFromLocalEDRBuild(t, define.Version())
	require.NoError(t, err, "error creating the EDR start agent fixture")
	require.NoError(t, startFixture.EnsurePrepared(ctx))

	startVersionInfo, err := startFixture.ExecVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, edrFlavor, startVersionInfo.Binary.Flavor, "the build under test is not an EDR build")

	// Install the EDR agent enrolled in Fleet.
	policyResp, agentID, err := tools.InstallAgentWithPolicy(ctx, t,
		atesting.InstallOpts{NonInteractive: true, Force: true, Privileged: true},
		startFixture, info.KibanaClient, defaultPolicy())
	require.NoError(t, err, "failed to install the agent with a policy")
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(t.Context()), time.Minute)
		defer cleanupCancel()
		assert.NoError(t, fleettools.UnEnrollAgent(cleanupCtx, info.KibanaClient, agentID))
	})

	// When the test fails, log what the agent and the collector report about osquery and Elastic Defend.
	// The diagnostics of an agent that is not healthy can't be collected, so this may be the only place
	// where the reason for the failure of these components is available. It runs before the uninstall.
	t.Cleanup(func() {
		if t.Failed() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(t.Context()), 3*time.Minute)
			defer cleanupCancel()
			srcPackage, err := startFixture.SrcPackage(cleanupCtx)
			if err != nil {
				t.Logf("Could not get the package of the installation: %v", err)
			}
			logInstalledComponentFiles(cleanupCtx, t, startFixture.AgentDataDir(), srcPackage)
			logSecurityComponentProblems(t, startFixture.AgentDataDir())
		}
	})

	t.Log("Installing the System integration with the policy Fleet generates from the package")
	systemInputs, err := installGeneratedPackagePolicy(ctx, info.KibanaClient, "system", integration.PreinstalledPackages["system"], policyResp.ID)
	require.NoError(t, err, "failed to install the System integration")
	t.Logf("Inputs of the generated System policy: %v", systemInputs)

	// Osquery Manager (osquery) and Auditd Manager (auditbeat, Linux only) must work in the EDR flavor too.
	for _, packageName := range edrSecurityPackages() {
		t.Logf("Installing the %s integration", packageName)
		_, err = installGeneratedPackagePolicy(ctx, info.KibanaClient, packageName, integration.PreinstalledPackages[packageName], policyResp.ID)
		require.NoErrorf(t, err, "failed to install the %s integration", packageName)
	}

	t.Log("Installing the Elastic Defend integration")
	pkgPolicyResp, err := installElasticDefendPackage(t, info, policyResp.ID)
	require.NoErrorf(t, err, "failed to install Elastic Defend, response was: %v", pkgPolicyResp)

	// Everything must work before the upgrade.
	verifyEDRAgent(ctx, t, info, startFixture, agentID, systemInputs, time.Time{})

	// Upgrade to a new build of the EDR flavor.
	newVersionBuildMetadata := "build" + time.Now().Format("20060102150405")
	parsedNewVersion := version.NewParsedSemVer(currentVersion.Major(), currentVersion.Minor(), currentVersion.Patch(), "", newVersionBuildMetadata)

	srcPackage, err := startFixture.SrcPackage(ctx)
	require.NoError(t, err, "error retrieving the start fixture source package")
	require.Contains(t, filepath.Base(srcPackage), "elastic-agent-edr-", "the start package is not an EDR package")

	versionForFixture, repackagedArchive, err := repackageArchive(t, srcPackage, newVersionBuildMetadata, currentVersion, parsedNewVersion)
	require.NoError(t, err)
	edrPackageDir := filepath.Dir(repackagedArchive)

	// An agent managed by Fleet can only be upgraded from the command line with --force, which does not
	// allow skipping the verification of the package. Sign the package and trust only that key.
	archive, err := os.Open(repackagedArchive)
	require.NoError(t, err)
	publicKey, signature := pgptest.Sign(t, archive)
	require.NoError(t, archive.Close())
	require.NoError(t, os.WriteFile(repackagedArchive+".asc", signature, 0o644))
	publicKeyPath := filepath.Join(t.TempDir(), "public.pgp")
	require.NoError(t, os.WriteFile(publicKeyPath, publicKey, 0o644))
	upgradeFlags := []string{"--force", "--skip-default-pgp", "--pgp-path", publicKeyPath}

	endFixture, err := atesting.NewFixture(t, versionForFixture.String(),
		atesting.WithFetcher(atesting.LocalFetcher(edrPackageDir, atesting.WithLocalFlavor(edrFlavor))))
	require.NoError(t, err, "error creating the EDR end agent fixture")
	require.NoError(t, endFixture.EnsurePrepared(ctx))

	endVersionInfo, err := endFixture.ExecVersion(ctx)
	require.NoError(t, err)
	require.Equal(t, edrFlavor, endVersionInfo.Binary.Flavor, "the upgrade target is not an EDR build")

	// The watcher is configured after enrollment, keeping the agent managed by Fleet.
	require.NoError(t, startFixture.Configure(ctx, []byte("fleet.enabled: true\n"+upgradetest.FastWatcherCfg)))

	t.Run("an EDR agent does not upgrade to a package of another flavor", func(t *testing.T) {
		// The same package, but named as a package of the standard flavor, is the only one available.
		otherFlavorDir := t.TempDir()
		otherFlavorName := strings.Replace(filepath.Base(repackagedArchive), "elastic-agent-edr-", "elastic-agent-", 1)
		require.NotEqual(t, filepath.Base(repackagedArchive), otherFlavorName)
		for _, suffix := range []string{"", ".sha512"} {
			content, err := os.ReadFile(repackagedArchive + suffix)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(otherFlavorDir, otherFlavorName+suffix), content, 0o644)) //nolint:gosec // G703: path in test temp dir
		}

		output, err := startFixture.Exec(ctx, append([]string{"upgrade", endVersionInfo.Binary.String(),
			"--source-uri", "file://" + otherFlavorDir}, upgradeFlags...))
		t.Logf("upgrade output (err: %v):\n%s", err, output)
		require.Error(t, err, "the upgrade must not use a package of another flavor")

		require.Never(t, func() bool {
			return upgradetest.CheckHealthyAndVersion(ctx, startFixture, endVersionInfo.Binary) == nil
		}, time.Minute, 5*time.Second, "the agent must not have moved to the end version")
		require.NoError(t, upgradetest.CheckHealthyAndVersion(ctx, startFixture, startVersionInfo.Binary),
			"the agent must still be healthy at the start version")
	})

	t.Log("Upgrading to the new EDR build")
	upgradeStarted := time.Now()
	output, err := startFixture.Exec(ctx, append([]string{"upgrade", endVersionInfo.Binary.String(),
		"--source-uri", "file://" + edrPackageDir}, upgradeFlags...))
	if err != nil {
		// The gRPC server can shut down before replying, which is expected, see PerformUpgrade.
		outputString := string(output)
		require.True(t, strings.Contains(outputString, "Unavailable") && strings.Contains(outputString, "EOF"),
			"failed to start the upgrade: %v\n%s", err, outputString)
	}

	require.NoError(t, upgradetest.WaitForWatcher(ctx, 5*time.Minute, 10*time.Second), "upgrade watcher did not start")
	require.NoError(t, upgradetest.WaitHealthyAndVersion(ctx, startFixture, endVersionInfo.Binary, 2*time.Minute, 10*time.Second, t))
	require.NoError(t, upgradetest.WaitForNoWatcher(ctx, 12*time.Minute, 10*time.Second, 10*time.Minute+15*time.Second),
		"upgrade watcher did not finish")
	require.NoError(t, upgradetest.CheckHealthyAndVersion(ctx, startFixture, endVersionInfo.Binary),
		"the agent was rolled back after the upgrade")

	require.Eventually(t, check.FleetAgentStatus(ctx, t, info.KibanaClient, agentID, "online"),
		5*time.Minute, 10*time.Second, "the upgraded agent is not online in Fleet")

	// Everything must still work after the upgrade, with new data collected after it started.
	verifyEDRAgent(ctx, t, info, startFixture, agentID, systemInputs, upgradeStarted)
}

// verifyEDRAgent verifies an installed EDR agent that has the System and Elastic Defend integrations:
// the flavor it is installed with and reports, the components it ships, and that all the inputs of
// both integrations are healthy and producing data. systemInputs are the enabled inputs of the
// generated System policy. When since is set, the metrics must have new data from after that time.
func verifyEDRAgent(ctx context.Context, t *testing.T, info *define.Info, fixture *atesting.Fixture, agentID string, systemInputs []string, since time.Time) {
	t.Helper()

	t.Run("flavor", func(t *testing.T) {
		versionInfo, err := fixture.ExecVersion(ctx)
		require.NoError(t, err)
		assert.Equal(t, edrFlavor, versionInfo.Binary.Flavor, "binary flavor")

		flavorFile := filepath.Join(fixture.AgentDataDir(), ".flavor")
		content, err := os.ReadFile(flavorFile)
		require.NoError(t, err, "the install must record its flavor")
		assert.Equal(t, edrFlavor, strings.TrimSpace(string(content)), "recorded flavor")

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			reported, err := fleetReportedFlavor(ctx, info.KibanaClient, agentID)
			require.NoError(c, err)
			assert.Equal(c, edrFlavor, reported)
		}, 3*time.Minute, 5*time.Second, "the agent does not report the edr flavor to Fleet")
	})

	t.Run("components", testComponentsPresence(ctx, fixture,
		[]componentPresenceDefinition{
			{"elastic-otel-collector", []string{"windows", "linux", "darwin"}},
			{"endpoint-security", []string{"windows", "linux", "darwin"}},
		},
		[]componentPresenceDefinition{
			{"pf-host-agent", []string{"linux"}},
			{"cloudbeat", []string{"linux"}},
			{"apm-server", []string{"windows", "linux", "darwin"}},
			{"fleet-server", []string{"windows", "linux", "darwin"}},
			{"pf-elastic-symbolizer", []string{"linux"}},
			{"pf-elastic-collector", []string{"linux"}},
		}))

	t.Run("integrations are healthy", func(t *testing.T) {
		agentClient := fixture.Client()
		require.NoError(t, agentClient.Connect(ctx), "could not connect to the local agent")
		defer agentClient.Disconnect()

		// Every component and unit must be healthy, including every input of the System integration
		// and the Elastic Defend input and output.
		require.Eventually(t,
			func() bool { return agentAndEndpointAreHealthy(t, ctx, agentClient) },
			endpointHealthPollingTimeout, time.Second,
			"the agent, its inputs or endpoint are not healthy")
	})

	t.Run("system integration data", func(t *testing.T) {
		verifySystemIntegrationData(ctx, t, info, fixture, agentID, systemInputs, since)
	})

	t.Run("osquery and auditd components run", func(t *testing.T) {
		verifySecurityComponentsRun(ctx, t, fixture)
	})
}

// logInstalledComponentFiles logs the state of the files in the components directory of each build
// installed in topDir: the size and hash of every file, whether it is the same as in the package that
// the agent was installed from, and on Windows the status of the signature of the executables. It is
// for failures where a component can't start, such as Windows refusing to run an executable because its
// signature is not valid, which means that the installed file is not the one that was signed. It is a
// debugging aid for failed tests, nothing here can fail the test.
func logInstalledComponentFiles(ctx context.Context, t *testing.T, topDir string, srcPackage string) {
	t.Helper()

	componentsDirs, err := filepath.Glob(filepath.Join(topDir, "data", "elastic-agent-*", "components"))
	if err != nil || len(componentsDirs) == 0 {
		t.Logf("No components directories to inspect in %s (error: %v)", topDir, err)
		return
	}

	var packageHashes map[string]string
	if srcPackage != "" {
		packageHashes, err = hashPackageComponentFiles(srcPackage)
		if err != nil {
			t.Logf("Could not hash the components of the package %s: %v", srcPackage, err)
		}
	}

	for _, componentsDir := range componentsDirs {
		entries, err := os.ReadDir(componentsDir)
		if err != nil {
			t.Logf("Could not read %s: %v", componentsDir, err)
			continue
		}

		var report []string
		var executables []string
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			path := filepath.Join(componentsDir, name)
			info, err := entry.Info()
			if err != nil {
				report = append(report, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			hash, err := hashFile(path)
			if err != nil {
				report = append(report, fmt.Sprintf("%s: size %d, could not hash: %v", name, info.Size(), err))
				continue
			}
			comparison := "not in the package"
			if want, ok := packageHashes[name]; ok {
				comparison = "SAME as in the package"
				if want != hash {
					comparison = "DIFFERENT from the package (" + want[:16] + ")"
				}
			}
			report = append(report, fmt.Sprintf("%s: size %d, sha256 %s, %s", name, info.Size(), hash[:16], comparison))
			if strings.EqualFold(filepath.Ext(name), ".exe") {
				executables = append(executables, path)
			}
		}
		t.Logf("Files in %s:\n%s", componentsDir, strings.Join(report, "\n"))

		if runtime.GOOS == "windows" {
			for _, executable := range executables {
				t.Logf("Signature of %s: %s", executable, authenticodeStatus(ctx, executable))
			}
		}
	}
}

// authenticodeStatus returns the status of the Authenticode signature of a file on Windows.
func authenticodeStatus(ctx context.Context, path string) string {
	script := fmt.Sprintf(`$s = Get-AuthenticodeSignature -LiteralPath '%s'; "$($s.Status) | $($s.StatusMessage) | $($s.SignerCertificate.Subject)"`, path)
	command := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("could not get it: %v: %s", err, strings.TrimSpace(string(output)))
	}
	return strings.TrimSpace(string(output))
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return hashReader(file)
}

func hashReader(r io.Reader) (string, error) {
	hash := sha256.New()
	if _, err := io.Copy(hash, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// hashPackageComponentFiles returns the hash of the files in the components directory of an Elastic
// Agent package, a zip or a tar.gz archive, by the name of the file in the directory.
func hashPackageComponentFiles(packagePath string) (map[string]string, error) {
	const componentsDir = "/components/"
	hashes := map[string]string{}

	// add records a file of the archive if it is directly in a components directory.
	add := func(name string, open func() (io.Reader, error)) error {
		name = filepath.ToSlash(name)
		index := strings.LastIndex(name, componentsDir)
		if index < 0 {
			return nil
		}
		fileName := name[index+len(componentsDir):]
		if fileName == "" || strings.Contains(fileName, "/") {
			return nil
		}
		reader, err := open()
		if err != nil {
			return err
		}
		hash, err := hashReader(reader)
		if err != nil {
			return err
		}
		hashes[fileName] = hash
		return nil
	}

	if strings.HasSuffix(packagePath, ".zip") {
		archive, err := zip.OpenReader(packagePath)
		if err != nil {
			return nil, err
		}
		defer archive.Close()
		for _, file := range archive.File {
			if file.FileInfo().IsDir() {
				continue
			}
			if err := add(file.Name, func() (io.Reader, error) { return file.Open() }); err != nil {
				return nil, err
			}
		}
		return hashes, nil
	}

	file, err := os.Open(packagePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if err := add(header.Name, func() (io.Reader, error) { return reader, nil }); err != nil {
			return nil, err
		}
	}
	return hashes, nil
}

// logSecurityComponentProblems logs the lines of the agent and collector logs of an installation that
// are about osquery or Elastic Defend and report an error or a warning, a failure or an exit status.
// topDir is the top directory of the installation. It is a debugging aid for failed tests, nothing
// here can fail the test.
func logSecurityComponentProblems(t *testing.T, topDir string) {
	t.Helper()

	const (
		maxLinesPerFile = 60
		maxLineLength   = 900
	)
	// The logs of each build are in a directory of their own under data/logs, older layouts have them
	// in the home directory of the build.
	var logFiles []string
	for _, pattern := range []string{
		filepath.Join(topDir, "data", "logs", "*", "*.ndjson"),
		filepath.Join(topDir, "data", "elastic-agent-*", "logs", "*.ndjson"),
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Logf("Could not look for agent logs with %s: %v", pattern, err)
			continue
		}
		logFiles = append(logFiles, matches...)
	}
	if len(logFiles) == 0 {
		var found []string
		for _, dir := range []string{filepath.Join(topDir, "data"), filepath.Join(topDir, "data", "logs")} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				found = append(found, fmt.Sprintf("%s: %v", dir, err))
				continue
			}
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			found = append(found, fmt.Sprintf("%s: %v", dir, names))
		}
		t.Logf("No agent logs to inspect in %s. What is there: %s", topDir, strings.Join(found, "; "))
		return
	}

	for _, logFile := range logFiles {
		content, err := os.ReadFile(logFile)
		if err != nil {
			t.Logf("Could not read %s: %v", logFile, err)
			continue
		}

		var matches []string
		for _, line := range strings.Split(string(content), "\n") {
			lower := strings.ToLower(line)
			if !strings.Contains(lower, "osquery") && !strings.Contains(lower, "endpoint") {
				continue
			}
			problem := strings.Contains(lower, `"log.level":"error"`) || strings.Contains(lower, `"log.level":"warn"`) ||
				strings.Contains(lower, "exit status") || strings.Contains(lower, "failed")
			if !problem {
				continue
			}
			if len(line) > maxLineLength {
				line = line[:maxLineLength] + "..."
			}
			matches = append(matches, line)
		}
		if len(matches) == 0 {
			continue
		}
		// The end of the log is what explains the state the test saw.
		if len(matches) > maxLinesPerFile {
			matches = matches[len(matches)-maxLinesPerFile:]
		}
		t.Logf("Osquery and endpoint problems in %s (last %d of the matching lines):\n%s",
			filepath.Base(logFile), len(matches), strings.Join(matches, "\n"))
	}
}

// edrSecurityPackages returns the integrations, besides System and Elastic Defend, that the EDR
// flavor must support on this platform: Osquery Manager everywhere and Auditd Manager on Linux.
func edrSecurityPackages() []string {
	packages := []string{"osquery_manager"}
	if runtime.GOOS == "linux" {
		packages = append(packages, "auditd_manager")
	}
	return packages
}

// verifySecurityComponentsRun verifies that the agent has the osquery component, and on Linux the
// auditd one, and that they are healthy.
func verifySecurityComponentsRun(ctx context.Context, t *testing.T, fixture *atesting.Fixture) {
	t.Helper()

	agentClient := fixture.Client()
	require.NoError(t, agentClient.Connect(ctx), "could not connect to the local agent")
	defer agentClient.Disconnect()

	expected := []string{"osquery"}
	if runtime.GOOS == "linux" {
		expected = append(expected, "audit/auditd")
	}
	for _, prefix := range expected {
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			state, err := agentClient.State(ctx)
			require.NoError(c, err)
			found := false
			for _, comp := range state.Components {
				if !strings.HasPrefix(comp.ID, prefix) {
					continue
				}
				found = true
				assert.Equal(c, client.Healthy, comp.State, "component %s is not healthy: %s", comp.ID, comp.Message)
			}
			assert.True(c, found, "the agent has no %s component", prefix)
		}, 5*time.Minute, 5*time.Second, "the %s component is not running healthy", prefix)
	}
}

// verifySystemIntegrationData verifies that every input of the generated System policy produces
// data: the logs inputs that apply to the platform (logfile and journald on Linux, winlog on
// Windows) and the system/metrics metricsets.
func verifySystemIntegrationData(ctx context.Context, t *testing.T, info *define.Info, fixture *atesting.Fixture, agentID string, systemInputs []string, since time.Time) {
	t.Helper()

	// The generated policy must have the inputs this platform can use. The System package decides
	// by the host which of its logs inputs apply, so on Linux it needs at least one of logfile and
	// journald.
	require.Contains(t, systemInputs, "system/metrics")
	if runtime.GOOS == "windows" {
		require.Contains(t, systemInputs, "winlog")
	} else {
		require.True(t, slices.Contains(systemInputs, "logfile") || slices.Contains(systemInputs, "journald"),
			"the generated System policy has neither the logfile nor the journald input: %v", systemInputs)
	}

	// system/metrics, available on every platform. These are metricsets the System package enables
	// by default.
	metricDatasets := []string{
		"system.cpu",
		"system.memory",
		"system.network",
		"system.process",
		"system.uptime",
		"system.socket_summary",
		"system.diskio",
		"system.filesystem",
		"system.fsstat",
	}
	if runtime.GOOS != "windows" {
		// load is not available on Windows.
		metricDatasets = append(metricDatasets, "system.load")
	}
	for _, dataset := range metricDatasets {
		t.Run("system/metrics "+dataset, func(t *testing.T) {
			requireDocuments(ctx, t, info, agentID, []string{dataset}, "", since)
		})
	}

	if runtime.GOOS == "windows" {
		// winlog
		for _, dataset := range []string{"system.application", "system.system"} {
			t.Run("winlog "+dataset, func(t *testing.T) {
				requireDocuments(ctx, t, info, agentID, []string{dataset}, "", time.Time{})
			})
		}
		return
	}

	// The package applies journald or logfile depending on the host, based on conditions in the
	// generated policy. The agent only runs the ones that apply, so verify the ones it runs.
	runsJournald, runsLogfile := agentRunsLogsInputs(ctx, t, fixture)
	t.Logf("The agent runs the journald input: %t, the logfile input: %t", runsJournald, runsLogfile)
	require.True(t, runsJournald || runsLogfile, "the agent runs neither the journald nor the logfile input of the System integration")
	if runsJournald {
		t.Run("journald", func(t *testing.T) {
			requireDocuments(ctx, t, info, agentID, []string{"system.syslog", "system.auth"}, "journald", time.Time{})
		})
	}
	if runsLogfile {
		t.Run("logfile", func(t *testing.T) {
			requireDocuments(ctx, t, info, agentID, []string{"system.syslog", "system.auth"}, "", time.Time{})
		})
	}
}

// agentRunsLogsInputs returns whether the agent has components running the journald and the logfile
// inputs.
func agentRunsLogsInputs(ctx context.Context, t *testing.T, fixture *atesting.Fixture) (journald bool, logfile bool) {
	t.Helper()

	agentClient := fixture.Client()
	require.NoError(t, agentClient.Connect(ctx), "could not connect to the local agent")
	defer agentClient.Disconnect()

	state, err := agentClient.State(ctx)
	require.NoError(t, err)
	for _, comp := range state.Components {
		switch {
		case strings.HasPrefix(comp.ID, "journald-"):
			journald = true
		case strings.HasPrefix(comp.ID, "log-"):
			// logfile policies run as the log input, not as filestream, which the agent monitoring uses.
			logfile = true
		}
	}
	return journald, logfile
}

// installGeneratedPackagePolicy adds a package to a policy using only the package name and version,
// which makes Fleet generate the package policy from the defaults of the package. It returns the
// types of the inputs that are enabled in the generated package policy.
func installGeneratedPackagePolicy(ctx context.Context, kibClient *kibana.Client, packageName string, packageVersion string, policyID string) ([]string, error) {
	request := map[string]interface{}{
		"name":      fmt.Sprintf("%s-%s", packageName, uuid.Must(uuid.NewV4()).String()),
		"namespace": "default",
		"policy_id": policyID,
		"package": map[string]interface{}{
			"name":    packageName,
			"version": packageVersion,
		},
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("error marshalling the package policy request: %w", err)
	}

	resp, err := kibClient.SendWithContext(ctx, http.MethodPost, "/api/fleet/package_policies", nil, nil, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("error creating the package policy: %w", err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("error reading the package policy response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("creating the package policy returned %d: %s", resp.StatusCode, responseBody)
	}

	var created struct {
		Item struct {
			Inputs []struct {
				Type    string `json:"type"`
				Enabled bool   `json:"enabled"`
			} `json:"inputs"`
		} `json:"item"`
	}
	if err := json.Unmarshal(responseBody, &created); err != nil {
		return nil, fmt.Errorf("error decoding the package policy response: %w", err)
	}
	var enabled []string
	for _, input := range created.Item.Inputs {
		if input.Enabled {
			enabled = append(enabled, input.Type)
		}
	}
	return enabled, nil
}

// requireDocuments waits until there is at least a document of one of the datasets for the agent,
// optionally only of the given input type and only newer than since.
func requireDocuments(ctx context.Context, t *testing.T, info *define.Info, agentID string, datasets []string, inputType string, since time.Time) {
	t.Helper()

	must := []map[string]interface{}{
		{"match": map[string]interface{}{"agent.id": agentID}},
	}
	if inputType != "" {
		must = append(must, map[string]interface{}{"match": map[string]interface{}{"input.type": inputType}})
	}
	filter := []map[string]interface{}{
		{"terms": map[string]interface{}{"data_stream.dataset": datasets}},
	}
	if !since.IsZero() {
		filter = append(filter, map[string]interface{}{
			"range": map[string]interface{}{"@timestamp": map[string]interface{}{"gte": since.UTC().Format(time.RFC3339)}},
		})
	}
	query := map[string]interface{}{
		"query": map[string]interface{}{
			"bool": map[string]interface{}{"must": must, "filter": filter},
		},
	}

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		docs, err := estools.PerformQueryForRawQuery(ctx, query, "*-*", info.ESClient)
		require.NoError(c, err, "error querying Elasticsearch")
		assert.Greater(c, docs.Hits.Total.Value, 0, "no documents for datasets %v (input %q, since %s)", datasets, inputType, since)
	}, 4*time.Minute, 5*time.Second, "no data in Elasticsearch for datasets %v (input %q)", datasets, inputType)
}

// fleetReportedFlavor returns the flavor the agent reports to Fleet in its local metadata.
func fleetReportedFlavor(ctx context.Context, kibClient *kibana.Client, agentID string) (string, error) {
	resp, err := kibClient.SendWithContext(ctx, http.MethodGet, fmt.Sprintf("/api/fleet/agents/%s", agentID), nil, nil, nil)
	if err != nil {
		return "", fmt.Errorf("error getting the agent from Fleet: %w", err)
	}
	defer resp.Body.Close()

	var body struct {
		Item struct {
			LocalMetadata struct {
				Elastic struct {
					Agent struct {
						Flavor string `json:"flavor"`
					} `json:"agent"`
				} `json:"elastic"`
			} `json:"local_metadata"`
		} `json:"item"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", fmt.Errorf("error decoding the agent from Fleet: %w", err)
	}
	if body.Item.LocalMetadata.Elastic.Agent.Flavor == "" {
		return "", fmt.Errorf("the agent has not reported a flavor to Fleet yet")
	}
	return body.Item.LocalMetadata.Elastic.Agent.Flavor, nil
}
