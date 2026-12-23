// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

// This file was contributed to by generative AI

//go:build mage

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elastic/elastic-agent/dev-tools/mage/otel"

	"github.com/jedib0t/go-pretty/v6/table"
	filecopy "github.com/otiai10/copy"

	metricbeat "github.com/elastic/beats/v7/metricbeat/scripts/mage"
	packetbeat "github.com/elastic/beats/v7/packetbeat/scripts/mage"
	osquerybeat "github.com/elastic/beats/v7/x-pack/osquerybeat/scripts/mage"
	xpacketbeat "github.com/elastic/beats/v7/x-pack/packetbeat/scripts/mage"

	"github.com/elastic/elastic-agent/dev-tools/devmachine"
	"github.com/elastic/elastic-agent/dev-tools/licenses"
	devtools "github.com/elastic/elastic-agent/dev-tools/mage"
	"github.com/elastic/elastic-agent/dev-tools/mage/downloads"
	"github.com/elastic/elastic-agent/dev-tools/mage/manifest"
	"github.com/elastic/elastic-agent/dev-tools/mage/pkgcommon"
	"github.com/elastic/elastic-agent/dev-tools/mage/release"
	"github.com/elastic/elastic-agent/dev-tools/packaging"
	"github.com/elastic/elastic-agent/pkg/testing/buildkite"
	tcommon "github.com/elastic/elastic-agent/pkg/testing/common"
	"github.com/elastic/elastic-agent/pkg/testing/define"
	dockerprov "github.com/elastic/elastic-agent/pkg/testing/docker"
	"github.com/elastic/elastic-agent/pkg/testing/ess"
	"github.com/elastic/elastic-agent/pkg/testing/gcloud"
	"github.com/elastic/elastic-agent/pkg/testing/kubernetes"
	"github.com/elastic/elastic-agent/pkg/testing/kubernetes/kind"
	"github.com/elastic/elastic-agent/pkg/testing/kubernetes/microshift"
	"github.com/elastic/elastic-agent/pkg/testing/local"
	"github.com/elastic/elastic-agent/pkg/testing/multipass"
	"github.com/elastic/elastic-agent/pkg/testing/runner"
	"github.com/elastic/elastic-agent/pkg/testing/tools/git"
	pv "github.com/elastic/elastic-agent/pkg/testing/tools/product_versions"
	"github.com/elastic/elastic-agent/pkg/testing/tools/snapshots"
	"github.com/elastic/elastic-agent/pkg/version"
	"github.com/elastic/elastic-agent/testing/integration/k8s"
	"github.com/elastic/elastic-agent/testing/upgradetest"
	bversion "github.com/elastic/elastic-agent/version"

	// mage:import
	"github.com/elastic/elastic-agent/dev-tools/mage/target/common"
	// mage:import
	_ "github.com/elastic/elastic-agent/dev-tools/mage/target/integtest/notests"
	// mage:import update
	_ "github.com/elastic/elastic-agent/dev-tools/mage/target/update"
	// mage:import
	"github.com/elastic/elastic-agent/dev-tools/mage/target/test"

	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
	"golang.org/x/sync/errgroup"
	"gopkg.in/yaml.v3"

	"helm.sh/helm/v4/pkg/action"
	helmchartcommon "helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/loader"
	"helm.sh/helm/v4/pkg/cli"
	"helm.sh/helm/v4/pkg/downloader"
	"helm.sh/helm/v4/pkg/getter"
	"helm.sh/helm/v4/pkg/registry"
	releasev1 "helm.sh/helm/v4/pkg/release/v1"
	repo "helm.sh/helm/v4/pkg/repo/v1"
)

const (
	goLicenserRepo   = "github.com/elastic/go-licenser"
	buildDir         = "build"
	metaDir          = "_meta"
	configFile       = "elastic-agent.yml"
	checksumFilename = "checksum.yml"
	commitLen        = 7

	cloudImageTmpl = "docker.elastic.co/observability-ci/elastic-agent:%s"

	baseURLForSnapshotDRA = "https://snapshots.elastic.co/"

	helmChartPath      = "./deploy/helm/elastic-agent"
	helmOtelChartPath  = "./deploy/helm/edot-collector/kube-stack"
	helmMOtelChartPath = "./deploy/helm/edot-collector/kube-stack/managed_otlp"
	sha512FileExt      = ".sha512"
)

var (
	// Aliases for commands required by master makefile
	Aliases = map[string]interface{}{
		"build": Build.All,
		"demo":  Demo.Enroll,
	}

	errNoManifest         = fmt.Errorf("missing %q environment variable", devtools.ManifestUrlEnvVar)
	errNoAgentDropPath    = errors.New("missing AGENT_DROP_PATH environment variable")
	errAtLeastOnePlatform = errors.New("elastic-agent package is expected to build at least one platform package")

	// goIntegTestTimeout is the timeout passed to each instance of 'go test' used in integration tests.
	goIntegTestTimeout = 2 * time.Hour
	// goProvisionAndTestTimeout is the timeout used for both provisioning and running tests.
	goProvisionAndTestTimeout = goIntegTestTimeout + 30*time.Minute
)

func init() {
	common.RegisterCheckDeps(Update, Check.All, Otel.Readme)
	test.RegisterDeps(UnitTest)
}

// Default set to build everything by default.
var Default = Build.All

// Build namespace used to build binaries.
type Build mg.Namespace

// Test namespace contains all the task for testing the projects.
type Test mg.Namespace

// Check namespace contains tasks related check the actual code quality.
type Check mg.Namespace

// Prepare tasks related to bootstrap the environment or get information about the environment.
type Prepare mg.Namespace

// Demo runs agent out of container.
type Demo mg.Namespace

// Dev runs package and build for dev purposes.
type Dev mg.Namespace

// Cloud produces or pushes cloud image for cloud testing.
type Cloud mg.Namespace

// Integration namespace contains tasks related to operating and running integration tests.
type Integration mg.Namespace

// Otel namespace contains Open Telemetry related tasks.
type Otel mg.Namespace

// Devmachine namespace contains tasks related to remote development machines.
type Devmachine mg.Namespace

// Release namespace contains tasks for release automation.
type Release mg.Namespace

func CheckNoChanges() error {
	fmt.Println(">> fmt - go run")
	err := sh.RunV("go", "mod", "tidy", "-v")
	if err != nil {
		return fmt.Errorf("failed running go mod tidy, please fix the issues reported: %w", err)
	}
	fmt.Println(">> fmt - git diff")
	err = sh.RunV("git", "diff")
	if err != nil {
		return fmt.Errorf("failed running git diff, please fix the issues reported: %w", err)
	}
	fmt.Println(">> fmt - git update-index")
	err = sh.RunV("git", "update-index", "--refresh")
	if err != nil {
		return fmt.Errorf("failed running git update-index --refresh, please fix the issues reported: %w", err)
	}
	fmt.Println(">> fmt - git diff-index")
	err = sh.RunV("git", "diff-index", "--exit-code", "HEAD", " --")
	if err != nil {
		return fmt.Errorf("failed running go mod tidy, please fix the issues reported: %w", err)
	}
	return nil
}

// Env returns information about the environment.
func (Prepare) Env() error {
	mg.Deps(Mkdir("build"), Build.GenerateConfig)
	if err := RunGo("version"); err != nil {
		return err
	}
	return RunGo("env")
}

// Build builds the agent binary with DEV flag set.
func (Dev) Build(ctx context.Context) {
	cfg := devtools.SettingsFromContext(ctx).WithDevBuild(true)
	ctx = devtools.ContextWithSettings(ctx, cfg)
	mg.CtxDeps(ctx, Build.All)
}

// Package bundles the agent binary with DEV flag set.
func (Dev) Package(ctx context.Context) {
	cfg := devtools.SettingsFromContext(ctx).WithDevBuild(true)
	if !cfg.Build.ExternalBuildSet {
		cfg = cfg.WithExternalBuild(true)
	}
	ctx = devtools.ContextWithSettings(ctx, cfg)
	mg.CtxDeps(ctx, Package)
}

func (Dev) RegenerateMocks() error {
	err := sh.Run("go", "tool", "mockery")
	if err != nil {
		return fmt.Errorf("generating mocks: %w", err)
	}

	mg.SerialDeps(devtools.Format)
	return nil
}

// InstallGoLicenser install go-licenser to check license of the files.
func (Prepare) InstallGoLicenser() error {
	return GoInstall(goLicenserRepo)
}

// InstallGolangciLint downloads and installs golangci-lint using the version
// specified in .tool-versions.
func (Prepare) InstallGolangciLint() error {
	return devtools.InstallGolangciLint()
}

// All build all the things for the current projects.
func (Build) All() {
	mg.Deps(Build.Binary)
}

// GenerateConfig generates the configuration from _meta/elastic-agent.yml
func (Build) GenerateConfig() error {
	mg.Deps(Mkdir(buildDir))
	return sh.Copy(filepath.Join(buildDir, configFile), filepath.Join(metaDir, configFile))
}

// windowsArchiveRootBinaryForGoArch compiles a binary to be placed at the root of the windows elastic-agent archive. This binary
// is a thin proxy to the actual elastic-agent binary that resides in the data/elastic-agent-{commit-short-sha}
// directory of the archive.
func (Build) windowsArchiveRootBinaryForGoArch(ctx context.Context, goarch string) error {
	fmt.Printf("--- Compiling root binary for %s windows archive\n", goarch)
	cfg := devtools.SettingsFromContext(ctx)
	hashShort := cfg.AgentCoreCommitHashShort()

	outputName := "elastic-agent-archive-root"
	if runtime.GOOS != "windows" {
		// add the .exe extension on non-windows platforms
		outputName += ".exe"
	}

	args := devtools.BuildArgs{
		Name:        outputName,
		OutputDir:   filepath.Join(buildDir, fmt.Sprintf("windows-%s-archive-root-binary", goarch)),
		InputFiles:  []string{"wrapper/windows/archive-proxy/main.go"},
		CGO:         false,
		WinMetadata: true,
		ExtraFlags: []string{
			"-buildmode", "pie", // windows versions inside the support matrix do support position independent code
			"-trimpath", // Remove all file system paths from the compiled executable, to improve build reproducibility
		},
		Vars: map[string]string{
			"main.CommitSHA": hashShort,
		},
		Env: map[string]string{
			"GOOS":   "windows",
			"GOARCH": goarch,
		},
		LDFlags: []string{
			"-s", // Strip all debug symbols from binary (does not affect Go stack traces).
		},
	}

	if cfg.Build.FIPSBuild {
		fipsConfig := packaging.Settings().FIPS
		supported := false
		for _, p := range fipsConfig.Compile.Platforms {
			if p.Platform() == "windows/"+goarch {
				supported = true
				break
			}
		}

		if supported {
			// there is no actual FIPS relevance for this particular binary
			// but better safe than sorry
			args.ExtraFlags = append(args.ExtraFlags, "-tags=requirefips")
			args.CGO = true
		}
	}

	return devtools.Build(ctx, cfg, args)
}

// WindowsArchiveRootBinary compiles a binary to be placed at the root of the windows elastic-agent archive. This binary
// is a thin proxy to the actual elastic-agent binary that resides in the data/elastic-agent-{commit-short-sha}
// directory of the archive.
func (Build) WindowsArchiveRootBinary(ctx context.Context) {
	cfg := devtools.SettingsFromContext(ctx)
	for _, p := range cfg.GetPlatforms() {
		if p.GOOS() == "windows" {
			mg.CtxDeps(ctx, mg.F(Build.windowsArchiveRootBinaryForGoArch, p.GOARCH()))
		}
	}
}

// GolangCrossBuild build the elastic-agent binary inside of the golang-builder.
// Do not use directly, use crossBuild instead.
func GolangCrossBuild(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGolangCrossBuildArgs(cfg)
	params.OutputDir = "build/golang-crossbuild"
	params.Package = "github.com/elastic/elastic-agent"
	injectBuildVars(cfg, params.Vars)

	// The elastic-agent binary is built without cgo on every platform. The
	// darwin Keychain access in internal/pkg/agent/vault uses purego, and
	// CGO_ENABLED=1 elsewhere would force external/dynamic linking against
	// glibc, which pulls in the cgo runtime support and NSS resolver as opaque
	// C objects that bypass the Go linker's dead code elimination entirely and
	// produces a dynamically linked binary instead of a static one.
	params.CGO = false
	params.ExtraFlags = append(params.ExtraFlags, "-tags="+grpcNoTraceTag)

	if err := devtools.GolangCrossBuild(ctx, cfg, params); err != nil {
		return err
	}

	return nil
}

// GolangCrossBuildEDR builds the EDR flavor of the elastic-agent binary
// inside the golang-builder. Do not use directly; use Build.CrossBuildEDR instead.
// The binary is stamped with release.flavor=edr and written as elastic-agent-edr-<goos>-<arch>
// so it can coexist with the standard elastic-agent-<goos>-<arch> in build/golang-crossbuild/.
func GolangCrossBuildEDR(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGolangCrossBuildArgs(cfg)
	params.OutputDir = "build/golang-crossbuild"
	params.Name = "elastic-agent-edr-" + cfg.Build.GOOS + "-" + cfg.Platform().Arch
	params.Package = "github.com/elastic/elastic-agent"
	injectBuildVars(cfg, params.Vars)
	params.Vars["github.com/elastic/elastic-agent/internal/pkg/release.flavor"] = "edr"
	params.ExtraFlags = append(params.ExtraFlags, "-tags=edr,"+grpcNoTraceTag)

	// Like the standard flavor, the EDR binary is built without cgo on every platform.
	params.CGO = false

	if err := devtools.GolangCrossBuild(ctx, cfg, params); err != nil {
		return err
	}

	return nil
}

// Binary build the fleet artifact.
func (Build) Binary(ctx context.Context) error {
	mg.Deps(Prepare.Env)

	cfg := devtools.SettingsFromContext(ctx)
	buildArgs := devtools.DefaultBuildArgs(cfg)
	buildArgs.OutputDir = buildDir
	// The elastic-agent binary does not use cgo.
	buildArgs.CGO = false
	buildArgs.ExtraFlags = append(buildArgs.ExtraFlags, "-tags="+grpcNoTraceTag)
	injectBuildVars(cfg, buildArgs.Vars)

	return devtools.Build(ctx, cfg, buildArgs)
}

// Clean up dev environment.
func (Build) Clean() error {
	absBuildDir, err := filepath.Abs(buildDir)
	if err != nil {
		return fmt.Errorf("cannot get absolute path of build dir: %w", err)
	}
	if err := os.RemoveAll(absBuildDir); err != nil {
		return fmt.Errorf("cannot remove build dir '%s': %w", absBuildDir, err)
	}

	unitBinariesPath, err := getUnitTestBinariesPath()
	if err != nil {
		return fmt.Errorf("cannot remove unit test binaries: %w", err)
	}
	integrationBinariesPath, err := getIntegrationTestBinariesPath()
	if err != nil {
		return fmt.Errorf("cannot remove integration test binaries: %w", err)
	}

	if mg.Verbose() {
		fmt.Println("removed", absBuildDir)
		for _, b := range unitBinariesPath {
			fmt.Println("removed", b)
		}
		for _, b := range integrationBinariesPath {
			fmt.Println("removed", b)
		}
	}

	return nil
}

// TestBinaries build the required binaries for the test suite.
func (Build) TestBinaries() error {
	mg.SerialDeps(Build.UnitTestBinaries, Build.IntegrationTestBinaries)
	return nil
}

// UnitTestBinaries builds only the binaries needed for unit tests.
func (Build) UnitTestBinaries() error {
	testBinaryPkgs, err := getUnitTestBinariesPath()
	if err != nil {
		return fmt.Errorf("cannot build unit test binaries: %w", err)
	}
	return buildTestBinaries(testBinaryPkgs)
}

// IntegrationTestBinaries builds only the binaries needed for integration tests.
func (Build) IntegrationTestBinaries() error {
	testBinaryPkgs, err := getIntegrationTestBinariesPath()
	if err != nil {
		return fmt.Errorf("cannot build integration test binaries: %w", err)
	}
	return buildTestBinaries(testBinaryPkgs)
}

// TestFakeComponent build just the test fake component.
func (Build) TestFakeComponent() error {
	return Build{}.IntegrationTestBinaries()
}

func getUnitTestBinariesPath() ([]string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("could not get working directory: %w", err)
	}

	testBinaryPkgs := []string{
		filepath.Join(wd, "pkg", "component", "fake", "component"),
		filepath.Join(wd, "internal", "pkg", "agent", "install", "testblocking"),
		filepath.Join(wd, "pkg", "core", "process", "testsignal"),
		filepath.Join(wd, "internal", "pkg", "agent", "application", "filelock", "testlocker"),
		filepath.Join(wd, "internal", "edot", "testing"),
	}
	return testBinaryPkgs, nil
}

func getIntegrationTestBinariesPath() ([]string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("could not get working directory: %w", err)
	}

	testBinaryPkgs := []string{
		filepath.Join(wd, "pkg", "component", "fake", "component"),
	}
	return testBinaryPkgs, nil
}

// buildTestBinaries builds the given test fixture binaries. They never need cgo, so they are always
// built with CGO_ENABLED=0, whatever the environment says.
func buildTestBinaries(testBinaryPkgs []string) error {
	wd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("could not get working directory: %w", err)
	}

	buildArgs := []string{"build", "-v"}
	if runtime.GOOS == "darwin" {
		osMajorVer, err := getMacOSMajorVersion()
		if err != nil {
			return fmt.Errorf("cannot determine darwin OS major version: %w", err)
		}

		if osMajorVer > 13 {
			// Workaround for https://github.com/golang/go/issues/67854 until it
			// is resolved.
			buildArgs = append(buildArgs, "-ldflags", "-extldflags='-ld_classic'")
		}
	}

	edotRoot := filepath.Join(wd, "internal", "edot")
	for _, pkg := range testBinaryPkgs {
		binary := filepath.Base(pkg)
		if runtime.GOOS == "windows" {
			binary += ".exe"
		}

		outputName := filepath.Join(pkg, binary)
		finalArgs := make([]string, 0, len(buildArgs)+4)

		// test binaries under internal/edot must be built using internal/edot's go.mod
		if strings.HasPrefix(pkg, edotRoot) {
			// use -C to run go from internal/edot directory so it uses that go.mod
			finalArgs = append(finalArgs, "-C", "internal/edot")
			finalArgs = append(finalArgs, buildArgs...)
			finalArgs = append(finalArgs, "-o", outputName)
			// calculate the relative path from internal/edot to the package
			relPath, err := filepath.Rel(edotRoot, pkg)
			if err != nil {
				return fmt.Errorf("could not determine relative path for %s: %w", pkg, err)
			}
			finalArgs = append(finalArgs, "./"+relPath)
		} else {
			finalArgs = append(finalArgs, buildArgs...)
			finalArgs = append(finalArgs, "-o", outputName, pkg)
		}

		if err = sh.RunWithV(map[string]string{"CGO_ENABLED": "0"}, mg.GoCmd(), finalArgs...); err != nil {
			return err
		}
		if err = os.Chmod(outputName, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// grpcNoTraceTag removes grpc's dependency on golang.org/x/net/trace, which executes html/template and so
// makes reflect.Value.MethodByName reachable. That disables the linker's method dead code elimination for
// the whole binary and costs many megabytes. Used for the elastic-agent and elastic-otel-collector builds.
// See Check.DeadCode.
const grpcNoTraceTag = "grpcnotrace"

// DeadCode verifies the elastic-agent binary does not link anything that disables the Go linker's method
// dead code elimination (a reachable reflect.Value.MethodByName / reflect.Type.Method call with a
// non-constant argument). When one is reachable the linker keeps every exported method of every reachable
// type. The check links the binary with -ldflags=-dumpdep and fails if any symbol is marked <ReflectMethod>.
func (Check) DeadCode(ctx context.Context) error {
	for _, tags := range []string{grpcNoTraceTag, "edr," + grpcNoTraceTag} {
		fmt.Printf(">> check:deadcode: linking with -tags=%s\n", tags)
		var out bytes.Buffer
		err := devtools.Run(ctx, map[string]string{"CGO_ENABLED": "0"}, io.Discard, &out, "go", "",
			"build", "-tags="+tags, "-ldflags=-dumpdep", "-o", os.DevNull, ".")
		if err != nil {
			return fmt.Errorf("go build failed: %w\n%s", err, out.String())
		}
		offenders := map[string]struct{}{}
		for _, line := range strings.Split(out.String(), "\n") {
			if i := strings.Index(line, " <ReflectMethod>"); i > 0 {
				offenders[line[:i]] = struct{}{}
			}
		}
		if len(offenders) > 0 {
			names := make([]string, 0, len(offenders))
			for n := range offenders {
				names = append(names, n)
			}
			sort.Strings(names)
			return fmt.Errorf("-tags=%s: the linker's method dead code elimination is disabled because these reachable "+
				"functions call reflect Method/MethodByName; find what imports them (go build -ldflags=-dumpdep) "+
				"and remove or avoid the dependency:\n  %s", tags, strings.Join(names, "\n  "))
		}
	}
	return nil
}

// All run all the code and docs checks.
func (Check) All() {
	mg.SerialDeps(Check.License, Integration.Check, Check.DocsFiles, Check.DeadCode)
}

// Lint downloads golangci-lint and runs the linter on current changes only.
func (Check) Lint(ctx context.Context) error {
	mg.Deps(Prepare.InstallGolangciLint)
	return devtools.Lint(ctx)
}

// LintAll downloads golangci-lint and runs the linter on the whole codebase.
func (Check) LintAll() error {
	mg.Deps(Prepare.InstallGolangciLint)
	return devtools.LintAll()
}

// License makes sure that all the Golang files have the appropriate license header.
func (Check) License() error {
	mg.Deps(Prepare.InstallGoLicenser)
	// exclude copied files until we come up with a better option
	return sh.RunV("go-licenser", "-d", "-license", licenses.Elasticv2LicenseName, "-exclude", "beats")
}

// DocsFiles validates that files required by the docs generation script exist.
func (Check) DocsFiles() error {
	fmt.Println("Validating files required by docs/scripts/update-docs/update-components-docs.py")

	requiredFiles := []string{
		"go.mod",
		"internal/edot/components.yml",
		"internal/edot/samples/linux/gateway.yml",
	}

	missing := false
	for _, file := range requiredFiles {
		if _, err := os.Stat(file); os.IsNotExist(err) {
			fmt.Printf("❌ Missing: %s\n", file)
			missing = true
		} else {
			fmt.Printf("✅ Found: %s\n", file)
		}
	}

	if missing {
		fmt.Println()
		return fmt.Errorf("one or more files required by the docs generation script are missing.\n" +
			"If these files were intentionally moved, please update:\n" +
			"  - docs/scripts/update-docs/update-components-docs.py\n" +
			"  - magefile.go (Check.DocsFiles function)\n" +
			"  - .github/workflows/validate-docs-structure.yml")
	}

	fmt.Println()
	fmt.Println("✅ All required files are present.")
	return nil
}

// Changes run git status --porcelain and return an error if we have changes or uncommitted files.
func (Check) Changes() error {
	out, err := sh.Output("git", "status", "--porcelain")
	if err != nil {
		return errors.New("cannot retrieve hash")
	}

	if len(out) != 0 {
		fmt.Fprintln(os.Stderr, "Changes:")
		fmt.Fprintln(os.Stderr, out)
		return fmt.Errorf("uncommitted changes")
	}
	return nil
}

// All runs all the unit tests of the root module (Test.Unit)
// and internal/edot (Test.UnitEdot). The two run in
// parallel and write to separate build/TEST-go-unit.* and
// build/TEST-go-unit_edot.* files.
func (Test) All(ctx context.Context) {
	mg.CtxDeps(ctx, Test.Unit, Test.UnitEdot)
}

// Unit runs all the unit tests of the root Go module. It does not reach
// internal/edot, which is a separate module; see Test.UnitEdot and Test.All.
func (Test) Unit(ctx context.Context) error {
	mg.Deps(Prepare.Env, Build.UnitTestBinaries)
	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGoTestUnitArgs(cfg)
	return devtools.GoTest(ctx, params)
}

// UnitNoCGO runs the unit tests of the root Go module with CGO_ENABLED=0, the
// way the elastic-agent binary itself is built. It guards against code that
// quietly depends on cgo (for example a file without a pure-Go fallback). The
// race detector is always off because it requires cgo. Results are written to
// build/TEST-go-unit_nocgo.*. internal/edot's own tests are not covered: the
// EDOT Collector needs cgo.
func (Test) UnitNoCGO(ctx context.Context) error {
	mg.Deps(Prepare.Env, Build.UnitTestBinaries)
	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGoTestUnitArgs(cfg)
	params.LogName = "Unit NoCGO"
	fileName := "build/TEST-go-unit_nocgo"
	params.OutputFile = fileName + ".out"
	params.JUnitReportFile = fileName + ".xml"
	if params.CoverageProfileFile != "" {
		params.CoverageProfileFile = fileName + ".cov"
	}
	params.Race = false
	params.Env["CGO_ENABLED"] = "0"
	return devtools.GoTest(ctx, params)
}

// FIPSOnlyUnit runs all the unit tests with GODEBUG=fips140=only.
func (Test) FIPSOnlyUnit(ctx context.Context) error {
	mg.Deps(Prepare.Env, Build.UnitTestBinaries)

	cfg := devtools.SettingsFromContext(ctx).WithFIPSBuild(true)
	params := devtools.DefaultGoTestUnitArgs(cfg)
	params.Env["FIPS"] = "true"
	params.Tags = append(params.Tags, "requirefips")
	return devtools.GoTest(ctx, params)
}

// UnitEdot runs all the unit tests of the internal/edot module (the EDOT Collector).
// internal/edot is a separate Go module, so Test.Unit does not reach its tests;
// Test.All runs both. Honours the same env vars as Test.Unit (RACE_DETECTOR,
// TEST_COVERAGE, FIPS); results are written to build/TEST-go-unit_edot.*.
func (Test) UnitEdot(ctx context.Context) error {
	mg.Deps(Prepare.Env)
	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGoTestUnitEdotArgs(cfg)
	return devtools.GoTest(ctx, params)
}

// Coverage takes the coverages report from running all the tests and display the results in the browser.
func (Test) Coverage() error {
	mg.Deps(Prepare.Env, Build.UnitTestBinaries)
	return RunGo("tool", "cover", "-html="+filepath.Join(buildDir, "coverage.out"))
}

// Package packages the Elastic Agent for distribution.
//
// With no env vars set, `mage package` on a fresh checkout produces a
// single host-native artifact (tar.gz on Unix, zip on Windows) built for
// the host platform, pulling external components from the manifest URL in
// .package-version. Override with PACKAGES=rpm,deb or PLATFORMS=linux/arm64
// etc.
//
// AGENT_CORE_SOURCE selects where elastic-agent-core comes from:
//   - "local" (default): compile from the current checkout via PackageAgentCore.
//   - "manifest":        download the pre-built core from MANIFEST_URL.
//
// MANIFEST_URL, when set, is the source of truth for version and snapshot.
// In "local" mode it also supplies external components (beats, osquery, ...);
// the manifest's elastic-agent-core entry is skipped because we are
// compiling it locally.
//
// The commit stamped into the resulting artifact follows the core source:
// local compiles stamp git HEAD (the commit actually baked into the binary);
// manifest downloads stamp the manifest's elastic-agent-core commit (the
// commit the downloaded binary was built at). Mixing the two produces
// packages whose metadata disagrees with their binary contents.
//
// SNAPSHOT, FIPS, VERSION_QUALIFIER, FLAVORS, DOCKER_VARIANTS, AGENT_DROP_PATH, and
// KEEP_ARCHIVE apply as documented on their respective settings.
func Package(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	start := time.Now()
	defer func() { fmt.Println("package ran for", time.Since(start)) }()

	if len(cfg.GetPlatforms()) == 0 {
		return errors.New("elastic-agent package is expected to build at least one platform package")
	}

	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}

	cfg, err = cfg.WithManifestInfo(ctx)
	if err != nil {
		return fmt.Errorf("failed downloading manifest: %w", err)
	}

	if cfg.Packaging.CoreSource == devtools.CoreSourceManifest && cfg.Packaging.Manifest == nil {
		return errors.New("AGENT_CORE_SOURCE=manifest requires MANIFEST_URL to be set")
	}

	pkgSpec, err := devtools.LoadElasticAgentPackageSpec(cfg.ElasticBeatsDir)
	if err != nil {
		return fmt.Errorf("error loading agent package spec: %w", err)
	}

	// Add tinit and jq, as declared in the hardening manifest, to the build
	// context of the ironbank Docker variant.
	if err := addIronbankResources(pkgSpec); err != nil {
		return fmt.Errorf("adding ironbank resources: %w", err)
	}

	// Pass the resolved settings to dependency targets. Without this,
	// PackageAgentCore would re-load settings from the environment and — not
	// being a .package-version opt-in target — name the core archive with
	// version/version.go's version instead of the one used for the package,
	// breaking the lookup in extractAgentCoreForPackage.
	ctx = devtools.ContextWithSettings(ctx, cfg)

	selectedFlavors := cfg.GetFlavors()
	for _, f := range selectedFlavors {
		if f != devtools.FlavorBasic && f != devtools.FlavorEDR {
			return fmt.Errorf("unsupported flavor %q, accepted values are %q and %q", f, devtools.FlavorBasic, devtools.FlavorEDR)
		}
	}
	buildBasic := slices.Contains(selectedFlavors, devtools.FlavorBasic)
	buildEDR := slices.Contains(selectedFlavors, devtools.FlavorEDR)

	// Only the basic flavor is packaged from elastic-agent-core, the EDR flavor has its own core.
	if buildBasic && cfg.Packaging.CoreSource == devtools.CoreSourceLocal {
		mg.CtxDeps(ctx, PackageAgentCore)
	}

	if cfg.Packaging.Manifest != nil {
		var filters []packaging.ComponentFilter
		if cfg.Packaging.CoreSource == devtools.CoreSourceLocal {
			// Skip the manifest's elastic-agent-core; we compiled it above.
			filters = append(filters, packaging.WithoutProjectName(devtools.AgentCoreProjectName))
		}

		if err := downloadManifest(ctx, cfg, pkgSpec, filters...); err != nil {
			return fmt.Errorf("failed downloading manifest components: %w", err)
		}
	}

	// When both flavors are built, keep the drop path alive so that
	// packageAgentEDR can reuse the already-downloaded component archives.
	keepArchive := cfg.Packaging.KeepArchive
	if buildBasic && buildEDR {
		cfg.Packaging.KeepArchive = true
	}

	if buildBasic {
		if err := packageAgent(ctx, cfg, pkgSpec); err != nil {
			return err
		}
	}

	// Build elastic-agent-edr-* artifacts.
	if buildEDR {
		edrSpec, err := devtools.LoadElasticAgentEDRPackageSpec(cfg.ElasticBeatsDir)
		if err != nil {
			return fmt.Errorf("error loading EDR package spec: %w", err)
		}
		if cfg.Packaging.CoreSource == devtools.CoreSourceLocal {
			mg.CtxDeps(ctx, PackageAgentEDRCore)
		}
		if err := packageAgentEDR(ctx, cfg, edrSpec, buildBasic, keepArchive); err != nil {
			return err
		}
	}

	return nil
}

// DownloadManifest downloads the provided manifest file into the predefined folder and downloads all components in the manifest.
func DownloadManifest(ctx context.Context) error {
	// Load elastic-agent packaging specs to correctly load component dependencies
	cfg := devtools.SettingsFromContext(ctx)
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	pkgSpec, err := devtools.LoadElasticAgentPackageSpec(cfg.ElasticBeatsDir)
	if err != nil {
		return err
	}
	return downloadManifest(ctx, cfg, pkgSpec)
}

func downloadManifest(ctx context.Context, cfg *devtools.Settings, pkgSpecs []devtools.OSPackageArgs, filters ...packaging.ComponentFilter) error {
	fmt.Println("--- Downloading manifest")
	start := time.Now()
	defer func() { fmt.Println("Downloading manifest took", time.Since(start)) }()

	dropPath := cfg.Packaging.AgentDropPath

	if dropPath == "" {
		return errNoAgentDropPath
	}

	if cfg.Packaging.ManifestURL == "" {
		return errNoManifest
	}

	platforms := cfg.GetPlatforms().Names()
	if len(platforms) == 0 {
		return errAtLeastOnePlatform
	}

	dependencies, err := extractComponentsFromSelectedPkgSpecs(cfg, pkgSpecs)
	if err != nil {
		return fmt.Errorf("failed extracting dependencies: %w", err)
	}

	// Only include components that support at least one of the selected package types
	filters = append(filters, supportsSelectedPackageTypesFilter(platforms, cfg.GetPackageTypes()))
	dependencies = packaging.FilterComponents(dependencies, filters...)

	if e := manifest.DownloadComponents(ctx, dependencies, cfg.Packaging.ManifestURL, platforms, dropPath); e != nil {
		return fmt.Errorf("failed to download the manifest file, %w", e)
	}
	log.Printf(">> Completed downloading packages from manifest into drop-in %s", dropPath)

	return nil
}

func extractComponentsFromSelectedPkgSpecs(cfg *devtools.Settings, pkgSpecs []devtools.OSPackageArgs) ([]packaging.BinarySpec, error) {
	// Extract the dependencies from the selected packages
	mappedDependencies := map[string]packaging.BinarySpec{}
	for _, pkg := range pkgSpecs {
		if isSelected(cfg, pkg) {
			if mg.Verbose() {
				log.Printf("package %s is selected, collecting dependencies", pkg.Spec.Name)
			}

			for _, component := range pkg.Spec.Components {
				if existingComp, ok := mappedDependencies[component.PackageName]; ok {
					// sanity check: verify that for the same packageName we have the same component spec
					if !existingComp.Equal(component) {
						return nil, fmt.Errorf("found component %+v and %+v sharing the same package name %q but they are not equal",
							existingComp, component, component.PackageName)
					}
				} else {
					mappedDependencies[component.PackageName] = component
					if mg.Verbose() {
						log.Printf("Added component %s to the list of component to download from manifest", component.PackageName)
					}
				}
			}
		}
	}

	// collect the dependencies into a slice
	dependencies := make([]packaging.BinarySpec, 0, len(mappedDependencies))
	for _, pkg := range mappedDependencies {
		dependencies = append(dependencies, pkg)
	}

	return dependencies, nil
}

func isSelected(cfg *devtools.Settings, pkg devtools.OSPackageArgs) bool {
	// Checks if this package is compatible with the FIPS settings
	if pkg.Spec.FIPS != cfg.Build.FIPSBuild {
		log.Printf("Skipping %s/%s package type because FIPS flag doesn't match [pkg=%v, build=%v]", pkg.Spec.Name, pkg.OS, pkg.Spec.FIPS, cfg.Build.FIPSBuild)
		return false
	}

	platforms := cfg.GetPlatforms()
	for _, platform := range platforms {
		if !isPackageSelectedForPlatform(pkg, platform) {
			continue
		}

		pkgTypesSelected := 0
		for _, pkgType := range pkg.Types {
			if !cfg.IsPackageTypeSelected(pkgType) {
				log.Printf("Skipping %s package type because it is not selected", pkgType)
				continue
			}

			if pkgType == devtools.Docker && !cfg.IsDockerVariantSelected(pkg.Spec.DockerVariant) {
				log.Printf("Skipping %s docker variant type because it is not selected", pkg.Spec.DockerVariant)
				continue
			}
			pkgTypesSelected++
		}
		// if we found at least one package type for one platform the package spec is selected
		return pkgTypesSelected > 0
	}
	return true
}

func isPackageSelectedForPlatform(pkg devtools.OSPackageArgs, platform devtools.BuildPlatform) bool {
	if pkg.OS == platform.GOOS() && (pkg.Arch == "" || pkg.Arch == platform.Arch()) {
		return true
	}

	return false
}

// FixDRADockerArtifacts is a workaround for the DRA artifacts produced by the package target. We had to do
// because the initial unified release manager DSL code required specific names that the package does not produce,
// we wanted to keep backwards compatibility with the artifacts of the unified release and the DRA.
// this follows the same logic as https://github.com/elastic/beats/blob/2fdefcfbc783eb4710acef07d0ff63863fa00974/.ci/scripts/prepare-release-manager.sh
func FixDRADockerArtifacts() error {
	fmt.Println("--- Fixing Docker DRA artifacts")
	distributionsPath := filepath.Join("build", "distributions")
	// Find all the files with the given name
	matches, err := filepath.Glob(filepath.Join(distributionsPath, "*docker.tar.gz*"))
	if err != nil {
		return err
	}
	if mg.Verbose() {
		log.Printf("--- Found artifacts to rename %s %d", distributionsPath, len(matches))
	}
	// Match the artifact name and break down into groups so that we can reconstruct the names as its expected by the DRA DSL
	// As SNAPSHOT keyword or BUILDID are optional, capturing the separator - or + with the value.
	artifactRegexp, err := regexp.Compile(`([\w+-]+)-(([0-9]+)\.([0-9]+)\.([0-9]+))([-|\+][\w]+)?-([\w]+)-([\w]+)\.([\w]+)\.([\w.]+)`)
	if err != nil {
		return err
	}
	for _, m := range matches {
		artifactFile, err := os.Stat(m)
		if err != nil {
			return fmt.Errorf("failed stating file: %w", err)
		}
		if artifactFile.IsDir() {
			continue
		}
		match := artifactRegexp.FindAllStringSubmatch(artifactFile.Name(), -1)
		// The groups here is tightly coupled with the regexp above.
		// match[0][6] already contains the separator so no need to add before the variable
		targetName := fmt.Sprintf("%s-%s%s-%s-image-%s-%s.%s", match[0][1], match[0][2], match[0][6], match[0][9], match[0][7], match[0][8], match[0][10])
		if mg.Verbose() {
			fmt.Printf("%#v\n", match)
			fmt.Printf("Artifact: %s \n", artifactFile.Name())
			fmt.Printf("Renamed:  %s \n", targetName)
		}
		renameErr := os.Rename(filepath.Join(distributionsPath, artifactFile.Name()), filepath.Join(distributionsPath, targetName))
		if renameErr != nil {
			return renameErr
		}
		if mg.Verbose() {
			fmt.Println("Renamed artifact")
		}
	}
	return nil
}

// TestPackages tests the generated packages (i.e. file modes, owners, groups).
func TestPackages(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	fmt.Println("--- TestPackages, the generated packages (i.e. file modes, owners, groups).")
	return devtools.TestPackages(cfg)
}

// RunGo runs go command and output the feedback to the stdout and the stderr.
func RunGo(args ...string) error {
	return sh.RunV(mg.GoCmd(), args...)
}

// GoInstall installs a tool by calling `go install <link>
func GoInstall(link string) error {
	_, err := sh.Exec(map[string]string{}, os.Stdout, os.Stderr, "go", "install", link)
	return err
}

// Mkdir returns a function that create a directory.
func Mkdir(dir string) func() error {
	return func() error {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("failed to create directory: %v, error: %w", dir, err)
		}
		return nil
	}
}

// Update is an alias for executing control protocol, configs, and specs.
func Update() {
	mg.Deps(Config, BuildPGP, BuildFleetCfg)
}

func EnsureCrossBuildOutputDir(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	repositoryRoot := cfg.ElasticBeatsDir
	return os.MkdirAll(filepath.Join(repositoryRoot, "build", "golang-crossbuild"), 0o770)
}

// CrossBuild cross-builds the beat for all target platforms.
func CrossBuild(ctx context.Context) error {
	mg.Deps(EnsureCrossBuildOutputDir)
	cfg := devtools.SettingsFromContext(ctx)
	return devtools.CrossBuild(ctx, cfg)
}

// CrossBuildEDR cross-builds the EDR flavor of the elastic-agent binary.
// The resulting binary is named elastic-agent-edr-<goos>-<arch> and is stamped with
// the EDR flavor ldflag so it can coexist with the standard build output.
func (Build) CrossBuildEDR(ctx context.Context) error {
	mg.Deps(EnsureCrossBuildOutputDir)
	cfg := devtools.SettingsFromContext(ctx)
	opts := []devtools.CrossBuildOption{devtools.WithTarget("golangCrossBuildEDR")}
	return devtools.CrossBuild(ctx, cfg, opts...)
}

// PackageAgentCore cross-builds and packages distribution artifacts containing
// only elastic-agent binaries with no extra files or dependencies.
//
// The commit stamped into both the binary (where applicable, e.g. the Windows
// .syso metadata) and the package metadata is always git HEAD: this is the
// commit the compiler bakes into the binary. AgentCoreCommitHash() delegates
// to git HEAD when Build.AgentCoreCommitHash is unset, so Package's
// CoreSourceLocal case (which never sets that field) is always correct here.
func PackageAgentCore(ctx context.Context) error {
	start := time.Now()
	defer func() { fmt.Println("packageAgentCore ran for", time.Since(start)) }()

	cfg := devtools.SettingsFromContext(ctx)

	// The elastic-agent-core spec only defines tgz/zip types. When only deb/rpm (or
	// docker) is selected the core build would produce nothing, causing
	// extractAgentCoreForPackage to fail. Add TarGz so the core archive is always
	// built regardless of which final package types were requested.
	if !cfg.IsPackageTypeSelected(devtools.TarGz) {
		cfg = cfg.WithAddedPackageType(devtools.TarGz)
		ctx = devtools.ContextWithSettings(ctx, cfg)
	}

	fmt.Println("--- Build elastic-agent-core")
	mg.CtxDeps(ctx, Update, Otel.Prepare, Otel.CrossBuild, CrossBuild, Build.WindowsArchiveRootBinary)

	fmt.Println("--- Package elastic-agent-core")
	coreSpec, err := devtools.LoadElasticAgentCorePackageSpec(cfg.ElasticBeatsDir)
	if err != nil {
		return err
	}
	// ran directly as we don't want mage to cache that it already called devtools.Package
	return devtools.Package(ctx, cfg, coreSpec)
}

// PackageAgentEDRCore cross-builds and packages the elastic-agent-edr-core intermediate
// artifact. This is the EDR flavor's equivalent of PackageAgentCore: it
// produces elastic-agent-edr-core-<version>-<platform>.tar.gz archives used as the
// input for the final elastic-agent-edr packaging step.
func PackageAgentEDRCore(ctx context.Context) error {
	start := time.Now()
	defer func() { fmt.Println("packageAgentEDRCore ran for", time.Since(start)) }()

	cfg := devtools.SettingsFromContext(ctx)

	fmt.Println("--- Build elastic-agent-edr-core")
	mg.CtxDeps(ctx, Update, Otel.Prepare, Otel.CrossBuildEDR, Build.CrossBuildEDR, Build.WindowsArchiveRootBinary)

	fmt.Println("--- Package elastic-agent-edr-core")
	coreSpec, err := devtools.LoadElasticAgentEDRCorePackageSpec(cfg.ElasticBeatsDir)
	if err != nil {
		return err
	}
	// ran directly as we don't want mage to cache that it already called devtools.Package
	return devtools.Package(ctx, cfg, coreSpec)
}

// Config generates both the short/reference/docker.
func Config(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	return devtools.Config(cfg, devtools.AllConfigTypes, ConfigFileParams(), ".")
}

// ControlProto generates pkg/agent/control/proto module.
func ControlProto(ctx context.Context) error {
	if err := sh.RunV(
		"protoc",
		"--go_out=pkg/control/v2/cproto", "--go_opt=paths=source_relative",
		"--go-grpc_out=pkg/control/v2/cproto", "--go-grpc_opt=paths=source_relative",
		"control_v2.proto"); err != nil {
		return err
	}

	if err := sh.RunV(
		"protoc",
		"--go_out=pkg/control/v1/proto", "--go_opt=paths=source_relative",
		"--go-grpc_out=pkg/control/v1/proto", "--go-grpc_opt=paths=source_relative",
		"control_v1.proto"); err != nil {
		return err
	}

	if err := devtools.AddLicenseHeaders(devtools.SettingsFromContext(ctx)); err != nil {
		return err
	}
	return devtools.GoImports()
}

func BuildPGP() error {
	// go run elastic-agent/dev-tools/cmd/buildpgp/build_pgp.go --in agent/spec/GPG-KEY-elasticsearch --out elastic-agent/pkg/release/pgp.go
	goF := filepath.Join("dev-tools", "cmd", "buildpgp", "build_pgp.go")
	in := "GPG-KEY-elasticsearch"
	out := filepath.Join("internal", "pkg", "release", "pgp.go")

	fmt.Printf(">> BuildPGP from %s to %s\n", in, out)
	return RunGo("run", goF, "--in", in, "--output", out)
}

// ConfigFileParams returns the parameters for generating OSS config.
func ConfigFileParams() devtools.ConfigFileParams {
	p := devtools.ConfigFileParams{
		Templates: []string{"_meta/config/*.tmpl"},
		Short: devtools.ConfigParams{
			Template: "_meta/config/elastic-agent.yml.tmpl",
		},
		Reference: devtools.ConfigParams{
			Template: "_meta/config/elastic-agent.reference.yml.tmpl",
		},
		Docker: devtools.ConfigParams{
			Template: "_meta/config/elastic-agent.docker.yml.tmpl",
		},
	}
	return p
}

// UnitTest performs unit test on agent.
func UnitTest() {
	mg.Deps(Test.All)
}

// BuildFleetCfg embed the default fleet configuration as part of the binary.
func BuildFleetCfg() error {
	goF := filepath.Join("dev-tools", "cmd", "buildfleetcfg", "buildfleetcfg.go")
	in := filepath.Join("_meta", "elastic-agent.fleet.yml")
	out := filepath.Join("internal", "pkg", "agent", "application", "configuration_embed.go")

	fmt.Printf(">> BuildFleetCfg %s to %s\n", in, out)
	return RunGo("run", goF, "--in", in, "--output", out)
}

// Enroll runs agent which enrolls before running.
func (Demo) Enroll(ctx context.Context) error {
	env := map[string]string{
		"FLEET_ENROLL": "1",
	}
	return runAgent(ctx, env)
}

// NoEnroll runs agent which does not enroll before running.
func (Demo) NoEnroll(ctx context.Context) error {
	env := map[string]string{
		"FLEET_ENROLL": "0",
	}
	return runAgent(ctx, env)
}

// Image builds a cloud image
func (Cloud) Image(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)

	// Configure for cloud image build
	cfg = cfg.WithPlatforms("linux/amd64").
		WithPackageTypes([]devtools.PackageType{devtools.Docker}).
		WithDevBuild(true).
		WithDockerVariants([]devtools.DockerVariant{devtools.Cloud})

	// Preserve FIPS setting from config (already parsed from environment)
	cfg = cfg.WithFIPSBuild(cfg.Build.FIPSBuild)

	// Enable external build if not already set
	if !cfg.Build.ExternalBuildSet {
		cfg = cfg.WithExternalBuild(true)
	}

	ctx = devtools.ContextWithSettings(ctx, cfg)
	return Package(ctx)
}

// Load loads an artifact as a docker image.
// Looks in build/distributions for an elastic-agent-cloud*.docker.tar.gz artifact and imports it as docker.elastic.co/beats-ci/elastic-agent-cloud:$VERSION
// DOCKER_IMPORT_SOURCE - override source for import
func (Cloud) Load(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	// Resolve the version the same way Package does so the artifact filename matches.
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	agentVersion := cfg.AgentPackageVersion()

	source := devtools.DistributionsDir + "/elastic-agent-cloud-" + agentVersion + "-SNAPSHOT-linux-" + runtime.GOARCH + ".docker.tar.gz"
	if cfg.Build.FIPSBuild {
		source = devtools.DistributionsDir + "/elastic-agent-cloud-fips-" + agentVersion + "-SNAPSHOT-linux-" + runtime.GOARCH + ".docker.tar.gz"
	}
	if cfg.Docker.ImportSource != "" {
		source = cfg.Docker.ImportSource
	}

	return sh.RunV("docker", "image", "load", "-i", source)
}

// Push builds a cloud image tags it correctly and pushes to remote image repo.
// Previous login to elastic registry is required!
func (Cloud) Push(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	// Resolve the version the same way Package does so the source image tag matches.
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	agentVersion := cfg.AgentPackageVersion()

	sourceCloudImageName := fmt.Sprintf("docker.elastic.co/beats-ci/elastic-agent-cloud:%s-SNAPSHOT", agentVersion)
	if cfg.Build.FIPSBuild {
		sourceCloudImageName = fmt.Sprintf("docker.elastic.co/beats-ci/elastic-agent-cloud-fips:%s-SNAPSHOT", agentVersion)
	}
	var targetTag string
	if cfg.Docker.CustomImageTag != "" {
		targetTag = cfg.Docker.CustomImageTag
	} else {
		targetTag = fmt.Sprintf("%s-%s-%d", agentVersion, dockerCommitHash(cfg), time.Now().Unix())
	}
	var targetCloudImageName string
	if cfg.Docker.CIElasticAgentDockerImage != "" {
		targetCloudImageName = fmt.Sprintf("%s:%s", cfg.Docker.CIElasticAgentDockerImage, targetTag)
	} else {
		targetCloudImageName = fmt.Sprintf(cloudImageTmpl, targetTag)
	}

	fmt.Printf(">> Setting a docker image tag to %s\n", targetCloudImageName)
	err = sh.RunV("docker", "tag", sourceCloudImageName, targetCloudImageName)
	if err != nil {
		return fmt.Errorf("failed setting a docker image tag: %w", err)
	}
	fmt.Println(">> Docker image tag updated successfully")

	fmt.Println(">> Pushing a docker image to remote registry")
	err = devtools.Retry(func() error {
		return sh.RunV("docker", "image", "push", targetCloudImageName)
	})
	if err != nil {
		return fmt.Errorf("failed pushing docker image: %w", err)
	}
	fmt.Printf(">> Docker image pushed to remote registry successfully: %s\n", targetCloudImageName)

	return nil
}

// Create a new devmachine that will be auto-deleted in 6 hours.
// Example: MACHINE_IMAGE="family/platform-ingest-elastic-agent-ubuntu-2204" ZONE="us-central1-a" mage devmachine:create "pavel-dev-machine"
// ZONE defaults to 'us-central1-a', MACHINE_IMAGE defaults to 'family/platform-ingest-elastic-agent-ubuntu-2204'
func (Devmachine) Create(ctx context.Context, instanceName string) error {
	if instanceName == "" {
		return errors.New(
			`instanceName is required.
	Example:
	mage devmachine:create "pavel-dev-machine"  `)
	}
	cfg := devtools.SettingsFromContext(ctx)
	return devmachine.Run(instanceName, cfg.DevMachine.MachineImage, cfg.DevMachine.Zone)
}

func Clean(ctx context.Context) error {
	if err := (Build{}).Clean(); err != nil {
		return err
	}
	cfg := devtools.SettingsFromContext(ctx)
	return devtools.Clean(cfg)
}

func dockerCommitHash(cfg *devtools.Settings) string {
	commit := cfg.Build.CommitHash()
	if len(commit) > commitLen {
		return commit[:commitLen]
	}
	return ""
}

func runAgent(ctx context.Context, env map[string]string) error {
	// Configure for linux/amd64 only to improve build time
	cfg := devtools.SettingsFromContext(ctx).WithPlatforms("+all linux/amd64")

	supportedEnvs := map[string]int{"FLEET_ENROLLMENT_TOKEN": 0, "FLEET_ENROLL": 0, "FLEET_SETUP": 0, "FLEET_TOKEN_NAME": 0, "KIBANA_HOST": 0, "KIBANA_PASSWORD": 0, "KIBANA_USERNAME": 0}

	tag := dockerTag(cfg)
	dockerImageOut, err := sh.Output("docker", "image", "ls")
	if err != nil {
		return err
	}

	// docker does not exists for this commit, build it
	if !strings.Contains(dockerImageOut, tag) {
		// produce docker package
		pkgSpec, err := devtools.LoadElasticAgentPackageSpec(cfg.ElasticBeatsDir)
		if err != nil {
			return err
		}
		err = packageAgent(ctx, cfg, pkgSpec)
		if err != nil {
			return fmt.Errorf("failed to package elastic-agent: %w", err)
		}

		dockerPackagePath := filepath.Join("build", "package", "elastic-agent", "elastic-agent-linux-amd64.docker", "docker-build")
		if err := os.Chdir(dockerPackagePath); err != nil {
			return err
		}

		// build docker image
		if err := dockerBuild(tag); err != nil {
			fmt.Println(">> Building docker images again (after 10 seconds)")
			// This sleep is to avoid hitting the docker build issues when resources are not available.
			time.Sleep(10 * time.Second)
			if err := dockerBuild(tag); err != nil {
				return err
			}
		}
	}

	// prepare env variables
	envs := []string{
		// providing default kibana to be fixed for os-es if not provided
		"KIBANA_HOST=http://localhost:5601",
	}

	envs = append(envs, os.Environ()...)
	for k, v := range env {
		envs = append(envs, fmt.Sprintf("%s=%s", k, v))
	}

	// run docker cmd
	dockerCmdArgs := []string{"run", "--network", "host"}
	for _, e := range envs {
		parts := strings.SplitN(e, "=", 2)
		if _, isSupported := supportedEnvs[parts[0]]; !isSupported {
			continue
		}

		// fix value
		e = fmt.Sprintf("%s=%s", parts[0], fixOsEnv(parts[0], parts[1]))

		dockerCmdArgs = append(dockerCmdArgs, "-e", e)
	}

	dockerCmdArgs = append(dockerCmdArgs, tag)
	return sh.Run("docker", dockerCmdArgs...)
}

func packageAgent(ctx context.Context, cfg *devtools.Settings, pkgSpecs []devtools.OSPackageArgs) error {
	fmt.Println("--- Package elastic-agent")

	// DependenciesVersion is populated by WithManifestInfo when MANIFEST_URL
	// is set; otherwise derive it from the beat version. The CoreSource
	// decision (whether to read core from build/distributions or DRA, and
	// whether to resolve component checksums via the manifest) is made
	// inside the functions that care, reading cfg.Packaging.CoreSource
	// directly.
	dependenciesVersion := cfg.Build.DependenciesVersion
	if dependenciesVersion == "" {
		agentCoreVersion := cfg.AgentQualifiedCoreVersion()
		if agentCoreVersion == "" {
			dependenciesVersion = bversion.GetDefaultVersion()
		} else {
			dependenciesVersion = agentCoreVersion
		}
		dependenciesVersion += devtools.MaybeSnapshotSuffix(cfg)
	}
	log.Printf("Packaging with dependenciesVersion: %s", dependenciesVersion)

	dependencies, err := extractComponentsFromSelectedPkgSpecs(cfg, pkgSpecs)
	if err != nil {
		return fmt.Errorf("failed extracting dependencies: %w", err)
	}

	if mg.Verbose() {
		log.Printf("dependencies extracted from package specs: %v", dependencies)
	}

	keepArchive := cfg.Packaging.KeepArchive
	platforms := cfg.GetPlatforms().Names()

	// download/copy all the necessary dependencies for packaging elastic-agent
	archivePath, dropPath, dependencies := collectPackageDependencies(cfg, platforms, dependenciesVersion, dependencies)

	// Update config with the drop path and update context
	cfg = cfg.WithAgentDropPath(dropPath)

	// cleanup after build
	if !keepArchive {
		defer os.RemoveAll(archivePath)
		defer os.RemoveAll(dropPath)
	}

	// create flat dir
	flatPath := filepath.Join(dropPath, ".elastic-agent_flat")
	if mg.Verbose() {
		log.Printf("--- creating flat dir in .elastic-agent_flat")
	}
	if err := os.MkdirAll(flatPath, 0o755); err != nil {
		return fmt.Errorf("creating flat dir %q: %w", flatPath, err)
	}
	defer os.RemoveAll(flatPath)
	// the versioned drop dirs are rebuilt from the archives on every run (see flattenDependencies),
	// so they are not kept with KEEP_ARCHIVE either
	defer func() {
		for _, pltf := range platforms {
			os.RemoveAll(filepath.Join(dropPath, manifest.PlatformPackages[pltf]))
		}
	}()

	// extract all dependencies from their archives into flat dir
	flattenDependencies(cfg, platforms, dependenciesVersion, archivePath, dropPath, flatPath, dependencies)

	// extract elastic-agent-core to be used for packaging
	err = extractAgentCoreForPackage(ctx, cfg, dependenciesVersion)
	if err != nil {
		return err
	}

	// build package and test
	if err := devtools.Package(ctx, cfg, pkgSpecs); err != nil {
		return err
	}
	return nil
}

// packageAgentEDR packages the EDR flavor of the elastic-agent.
// It mirrors packageAgent but extracts from elastic-agent-edr-core (build/core-edr/)
// and uses the EDR packaging spec.
//
// When reuseArchives is true the standard packaging pass already downloaded the component
// archives into the drop path, otherwise they are collected here. keepArchive keeps the
// drop path after packaging.
func packageAgentEDR(ctx context.Context, cfg *devtools.Settings, pkgSpecs []devtools.OSPackageArgs, reuseArchives, keepArchive bool) error {
	fmt.Println("--- Package elastic-agent-edr")

	dependenciesVersion := cfg.Build.DependenciesVersion
	if dependenciesVersion == "" {
		agentCoreVersion := cfg.AgentQualifiedCoreVersion()
		if agentCoreVersion == "" {
			dependenciesVersion = bversion.GetDefaultVersion()
		} else {
			dependenciesVersion = agentCoreVersion
		}
		dependenciesVersion += devtools.MaybeSnapshotSuffix(cfg)
	}
	log.Printf("EDR packaging with dependenciesVersion: %s", dependenciesVersion)

	dependencies, err := extractComponentsFromSelectedPkgSpecs(cfg, pkgSpecs)
	if err != nil {
		return fmt.Errorf("failed extracting EDR dependencies: %w", err)
	}

	platforms := cfg.GetPlatforms().Names()

	var archivePath, dropPath string
	if reuseArchives {
		// Reuse the drop path kept alive by Package (KeepArchive=true when both flavors are built).
		// The standard packaging run already downloaded and moved component archives into
		// dropPath/archives/; calling collectPackageDependencies again would call
		// movePackagesToArchive which globs dropPath/*.tar.gz — but those files were
		// already moved to the archives/ subdir in the first pass and are no longer at the
		// root. So we locate the drop path directly and reuse archives/ as-is.
		dropPath = cfg.Packaging.AgentDropPath
		if dropPath == "" {
			dropPath = filepath.Join("build", "distributions", "elastic-agent-drop")
			var absErr error
			dropPath, absErr = filepath.Abs(dropPath)
			if absErr != nil {
				return fmt.Errorf("obtaining absolute EDR drop path: %w", absErr)
			}
		}
		archivePath = filepath.Join(dropPath, "archives")
	} else {
		// The standard packaging pass did not run, collect the component archives here.
		archivePath, dropPath, dependencies = collectPackageDependencies(cfg, platforms, dependenciesVersion, dependencies)
	}

	cfg = cfg.WithAgentDropPath(dropPath)

	if !keepArchive {
		defer os.RemoveAll(dropPath)
	}

	flatPath := filepath.Join(dropPath, ".elastic-agent-edr_flat")
	if err := os.MkdirAll(flatPath, 0o755); err != nil {
		return fmt.Errorf("creating flat dir %q: %w", flatPath, err)
	}
	defer os.RemoveAll(flatPath)

	// When the standard packaging pass ran it already copied its components into the
	// per-platform drop directories. Remove them so the EDR flavor starts from a clean
	// state and does not trip the component overwrite check. The component archives in
	// archivePath are kept.
	for _, pltf := range platforms {
		versionedDropPath := filepath.Join(dropPath, manifest.PlatformPackages[pltf])
		if err := os.RemoveAll(versionedDropPath); err != nil {
			return fmt.Errorf("cleaning drop dir %q: %w", versionedDropPath, err)
		}
	}

	flattenDependencies(cfg, platforms, dependenciesVersion, archivePath, dropPath, flatPath, dependencies)

	err = extractAgentEDRCoreForPackage(ctx, cfg, dependenciesVersion)
	if err != nil {
		return err
	}

	if err := devtools.Package(ctx, cfg, pkgSpecs); err != nil {
		return err
	}
	return nil
}

// collectPackageDependencies performs the download (if it's an external dep), unpacking and move all the elastic-agent
// dependencies in the archivePath and dropPath
// NOTE: after the build is done the caller must delete archivePath and dropPath contents
func collectPackageDependencies(cfg *devtools.Settings, platforms []string, packageVersion string, dependencies []packaging.BinarySpec) (archivePath, dropPath string, d []packaging.BinarySpec) {
	dropPath = cfg.Packaging.AgentDropPath

	// try not to shadow too many variables
	var err error

	// build deps only when drop is not provided
	if dropPath == "" {
		// prepare new drop
		dropPath = filepath.Join("build", "distributions", "elastic-agent-drop")
		dropPath, err = filepath.Abs(dropPath)
		if err != nil {
			panic(fmt.Errorf("obtaining absolute path for default drop path: %w", err))
		}

		if mg.Verbose() {
			log.Printf(">> Creating drop-in folder %+v \n", dropPath)
		}
		archivePath = movePackagesToArchive(dropPath, platforms, packageVersion, dependencies)

		if cfg.Build.ExternalBuild {

			if mg.Verbose() {
				log.Print(">>> Using external builds to collect components")
			}

			// Only log fatal logs for logs produced. This is the global logger
			// used by github.com/elastic/elastic-agent/dev-tools/mage/downloads which can only be configured globally like this.
			//
			// Using FatalLevel avoids filling the build log with scary looking errors when we attempt to
			// download artifacts on unsupported platforms and choose to ignore the errors.
			//
			// Change this to InfoLevel to see exactly what the downloader is doing.
			downloads.LogLevel.Set(downloads.FatalLevel)

			errGroup, ctx := errgroup.WithContext(context.Background())

			for _, spec := range dependencies {
				for _, platform := range platforms {

					if !spec.SupportsPlatform(platform) {
						log.Printf(">>> Binary %s does not support %s, download skipped\n", spec.BinaryName, platform)
						continue
					}

					if mg.Verbose() {
						log.Printf(">>> Looking for component %s/%s", spec.BinaryName, platform)
					}
					if supportsAtLeastOnePackageType(platform, spec, cfg.GetPackageTypes()) {
						targetPath := filepath.Join(archivePath, manifest.PlatformPackages[platform])
						if err := os.MkdirAll(targetPath, 0o755); err != nil {
							panic(fmt.Errorf("creating target dir %q: %w", targetPath, err))
						}
						packageName := spec.GetPackageName(packageVersion, platform)
						if mg.Verbose() {
							log.Printf(">>> Downloading package %s component %s/%s", packageName, spec.BinaryName, platform)
						}
						errGroup.Go(downloadBinary(ctx, spec.ProjectName, packageName, spec.BinaryName, platform, packageVersion, targetPath))
					}
				}
			}

			err = errGroup.Wait()
			if err != nil {
				panic(err)
			}
		}
	} else {
		archivePath = movePackagesToArchive(dropPath, platforms, packageVersion, dependencies)
	}

	// Only include components that support at least one of the selected package types
	dependencies = packaging.FilterComponents(dependencies, supportsSelectedPackageTypesFilter(platforms, cfg.GetPackageTypes()))

	return archivePath, dropPath, dependencies
}

func supportsAtLeastOnePackageType(platform string, spec packaging.BinarySpec, packageTypes []devtools.PackageType) bool {
	for _, pkgType := range packageTypes {
		if mg.Verbose() {
			log.Printf(">>> Evaluating pkgType %v for component %s/%s", pkgType, spec.BinaryName, platform)
		}
		if !spec.SupportsPackageType(pkgcommon.PackageType(pkgType)) {
			continue
		}
		if mg.Verbose() {
			log.Printf(">>> Selecting component %s/%s because of pkgType %s", spec.BinaryName, platform, pkgType)
		}
		return true
	}
	log.Printf(">>> Component %s/%s not supported for any of the selected package types %v. Skipping...", spec.BinaryName, platform, packageTypes)
	return false
}

// supportsSelectedPackageTypesFilter returns a filter which will exclude components that do not support at least one of the selected package types
func supportsSelectedPackageTypesFilter(platforms []string, packageTypes []devtools.PackageType) packaging.ComponentFilter {
	return func(dep packaging.BinarySpec) bool {
		// If there are no package types set, return true to include all components by default
		if len(packageTypes) == 0 {
			return true
		}
		for _, platform := range platforms {
			if supportsAtLeastOnePackageType(platform, dep, packageTypes) {
				return true
			}
		}
		if mg.Verbose() {
			log.Printf(">>> Filtering out component %s as it doesn't support any selected package types %v", dep.BinaryName, packageTypes)
		}
		return false
	}
}

func removePythonWheels(cfg *devtools.Settings, matches []string, version string, dependencies []packaging.BinarySpec) []string {
	if hasSnapshotEnv(cfg) {
		version = fmt.Sprintf("%s-SNAPSHOT", version)
	}

	var wheels []string
	for _, spec := range dependencies {
		if spec.PythonWheel {
			wheels = append(wheels, spec.GetPackageName(version, ""))
		}
	}

	cleaned := make([]string, 0, len(matches))
	for _, path := range matches {
		if !slices.Contains(wheels, filepath.Base(path)) {
			cleaned = append(cleaned, path)
		}
	}
	return cleaned
}

// flattenDependencies will extract all the required packages collected in archivePath and dropPath in flatPath and
// regenerate checksums. When CoreSource is manifest, manifest-declared SHAs
// are used for component checksums; otherwise checksums are computed from
// the local files.
func flattenDependencies(cfg *devtools.Settings, platforms []string, dependenciesVersion, archivePath, dropPath, flatPath string, dependencies []packaging.BinarySpec) {
	for _, pltf := range platforms {

		rp := manifest.PlatformPackages[pltf]

		targetPath := filepath.Join(archivePath, rp)
		versionedFlatPath := filepath.Join(flatPath, rp)
		versionedDropPath := filepath.Join(dropPath, rp)
		if err := os.MkdirAll(targetPath, 0o755); err != nil {
			panic(fmt.Errorf("creating target dir %q: %w", targetPath, err))
		}
		if err := os.MkdirAll(versionedFlatPath, 0o755); err != nil {
			panic(fmt.Errorf("creating versioned flat dir %q: %w", versionedFlatPath, err))
		}
		// KEEP_ARCHIVE only caches the downloaded archives: the versioned drop dir is rebuilt from them on
		// every run, so remove what a previous build left there instead of merging into it
		if err := os.RemoveAll(versionedDropPath); err != nil {
			panic(fmt.Errorf("cleaning versioned drop dir %q: %w", versionedDropPath, err))
		}
		if err := os.MkdirAll(versionedDropPath, 0o755); err != nil {
			panic(fmt.Errorf("creating versioned drop dir %q: %w", versionedDropPath, err))
		}

		// untar all
		matches, err := filepath.Glob(filepath.Join(targetPath, "*tar.gz"))
		if err != nil {
			panic(err)
		}
		zipMatches, err := filepath.Glob(filepath.Join(targetPath, "*zip"))
		if err != nil {
			panic(err)
		}
		matches = append(matches, zipMatches...)

		if mg.Verbose() {
			log.Printf("--- Unfiltered dependencies to flatten in %s : %v", targetPath, matches)
		}

		// never flatten any python wheels, the packages.yml and docker should handle
		// those specifically so that the python wheels are installed into the container
		matches = removePythonWheels(cfg, matches, dependenciesVersion, dependencies)

		if mg.Verbose() {
			log.Printf("--- Extracting into the flat dir: %v", matches)
		}

		for _, m := range matches {
			stat, err := os.Stat(m)
			if os.IsNotExist(err) {
				log.Printf("--- File %s not found: %v", m, err)
				continue
			} else if err != nil {
				panic(fmt.Errorf("failed stating file: %w", err))
			}

			if stat.IsDir() {
				continue
			}
			if mg.Verbose() {
				log.Printf(">>> Extracting %s to %s", m, versionedFlatPath)
			}

			if err := devtools.Extract(m, versionedFlatPath); err != nil {
				panic(err)
			}
		}

		var checksums map[string]string
		// Manifest-declared SHAs are only correct when every binary being
		// checksummed came from the manifest — i.e. CoreSource=manifest. When
		// the core was compiled locally, its on-disk SHA wouldn't match the
		// manifest's entry, so compute everything from the files on disk.
		if cfg.Packaging.CoreSource == devtools.CoreSourceManifest {
			checksums = devtools.ChecksumsWithManifest(pltf, dependenciesVersion, versionedFlatPath, versionedDropPath, cfg.Packaging.Manifest, dependencies)
		} else {
			checksums = devtools.ChecksumsWithoutManifest(pltf, dependenciesVersion, versionedFlatPath, versionedDropPath, dependencies)
		}

		if err := appendComponentChecksums(versionedDropPath, checksums); err != nil {
			panic(err)
		}
	}
}

// simple struct to deserialize branch information.
// When we remove snapshot API dependency this can go in the artifact api client code
type branchInfo struct {
	Version     string `json:"version"`
	BuildID     string `json:"build_id"`
	ManifestURL string `json:"manifest_url"`
	SummaryURL  string `json:"summary_url"`
}

// FetchLatestAgentCoreStagingDRA is a mage target that will retrieve the elastic-agent-core DRA artifacts and
// place them under build/dra/buildID. It accepts one argument that has to be a release branch present in staging DRA
func FetchLatestAgentCoreStagingDRA(ctx context.Context, branch string) error {
	cfg := devtools.SettingsFromContext(ctx)
	components, err := packaging.Components()
	if err != nil {
		return fmt.Errorf("retrieving defined components: %w", err)
	}
	elasticAgentCoreComponents := packaging.FilterComponents(components, packaging.WithProjectName(devtools.AgentCoreProjectName), packaging.WithFIPS(cfg.Build.FIPSBuild))

	if len(elasticAgentCoreComponents) != 1 {
		return fmt.Errorf(
			"found an unexpected number of elastic-agent-core components (should be 1) [projectName: %q, fips: %v]: %v",
			devtools.AgentCoreProjectName,
			cfg.Build.FIPSBuild,
			elasticAgentCoreComponents,
		)
	}

	elasticAgentCoreComponent := elasticAgentCoreComponents[0]

	branchInformation, err := findLatestBuildForBranch(ctx, baseURLForSnapshotDRA, branch)
	if err != nil {
		return fmt.Errorf("getting latest build for branch %q: %w", branch, err)
	}

	// Create a dir with the buildID at <root>/build/core/<buildID>
	repositoryRoot := cfg.ElasticBeatsDir
	coreDownloadDir := filepath.Join(repositoryRoot, "build", "core")
	err = os.MkdirAll(coreDownloadDir, 0o770)
	if err != nil {
		return fmt.Errorf("creating %q directory: %w", coreDownloadDir, err)
	}

	build, err := manifest.DownloadManifest(ctx, branchInformation.ManifestURL)
	if err != nil {
		return fmt.Errorf("downloading manifest from %q: %w", branchInformation.ManifestURL, err)
	}

	artifacts, err := downloadDRAArtifacts(ctx, &build, build.Version, coreDownloadDir, cfg.GetPlatforms().Names(), elasticAgentCoreComponent)
	if err != nil {
		return fmt.Errorf("downloading DRA artifacts from %q: %w", branchInformation.ManifestURL, err)
	}

	fmt.Println("Downloaded agent core DRAs:")
	for k := range artifacts {
		fmt.Println(filepath.Join(coreDownloadDir, k))
	}
	return nil
}

func findLatestBuildForBranch(ctx context.Context, baseURL string, branch string) (*branchInfo, error) {
	// latest build info for a branch is at "<base url>/latest/<branch>.json"
	branchLatestBuildUrl := strings.TrimSuffix(baseURL, "/") + fmt.Sprintf("/latest/%s.json", branch)
	var bi *branchInfo
	err := devtools.Retry(func() error {
		var fetchErr error
		bi, fetchErr = fetchBranchInfo(ctx, branchLatestBuildUrl)
		return fetchErr
	})
	if err != nil {
		return nil, err
	}

	if mg.Verbose() {
		log.Printf("Received branch information for %q: %+v", branch, bi)
	}

	return bi, nil
}

func fetchBranchInfo(ctx context.Context, branchLatestBuildUrl string) (*branchInfo, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, branchLatestBuildUrl, nil)
	if err != nil {
		return nil, fmt.Errorf("error composing request for finding latest build using %q: %w", branchLatestBuildUrl, err)
	}

	c := new(http.Client)
	resp, err := c.Do(request)
	if err != nil {
		return nil, fmt.Errorf("error fetching latest build using %q: %w", branchLatestBuildUrl, err)
	}
	if mg.Verbose() {
		log.Printf("Received response for %q : %+v", branchLatestBuildUrl, resp)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("bad HTTP status for GET %q: %d - %q", branchLatestBuildUrl, resp.StatusCode, resp.Status)
	}

	bi := new(branchInfo)
	// consume body
	err = json.NewDecoder(resp.Body).Decode(bi)
	if err != nil {
		return nil, fmt.Errorf("decoding json branch information: %w", err)
	}

	return bi, nil
}

func downloadDRAArtifacts(ctx context.Context, build *manifest.Build, version string, draDownloadDir string, platforms []string, components ...packaging.BinarySpec) (map[string]manifest.Package, error) {
	err := os.MkdirAll(draDownloadDir, 0o770)
	if err != nil {
		return nil, fmt.Errorf("creating %q directory: %w", draDownloadDir, err)
	}

	// sync access to the downloadedArtifacts map
	mx := new(sync.Mutex)
	downloadedArtifacts := map[string]manifest.Package{}
	errGrp, errCtx := errgroup.WithContext(ctx)

	var downloaders []func() error

	for _, comp := range components {
		for _, platform := range platforms {

			if !comp.SupportsPlatform(platform) {
				if mg.Verbose() {
					log.Printf("skipping download of %s/%s for platform %s as it's not supported", comp.ProjectName, comp.BinaryName, platform)
				}
				continue
			}

			project, ok := build.Projects[comp.ProjectName]
			if !ok {
				return nil, fmt.Errorf("project %q not found in manifest", comp.ProjectName)
			}

			if mg.Verbose() {
				log.Printf("build %q project %s packages: %+v", build.BuildID, comp.ProjectName, project)
			}

			packageName := comp.GetPackageName(version, platform)

			if packageSpec, ok := project.Packages[packageName]; ok {
				downloadFunc := func(pkgName string, pkgDesc manifest.Package) func() error {
					return func() error {
						artifactDownloadPath := filepath.Join(draDownloadDir, pkgName)
						artifactSHADownloadPath := filepath.Join(draDownloadDir, pkgName+sha512FileExt)

						err := manifest.DownloadArtifactWithChecksum(errCtx, pkgDesc.URL, artifactDownloadPath, pkgDesc.ShaURL, artifactSHADownloadPath)
						if err != nil {
							return fmt.Errorf("downloading %q: %w", pkgName, err)
						}

						// we should probably validate the signature, it can be done later as we return the package metadata
						// see https://github.com/elastic/elastic-agent/issues/4445

						mx.Lock()
						defer mx.Unlock()
						downloadedArtifacts[pkgName] = pkgDesc

						return nil
					}
				}(packageName, packageSpec)
				downloaders = append(downloaders, downloadFunc)
			} else {
				return nil, fmt.Errorf("package %q not found in project %q", packageName, comp.ProjectName)
			}

		}
	}

	for _, d := range downloaders {
		errGrp.Go(d)
	}

	return downloadedArtifacts, errGrp.Wait()
}

func extractAgentCoreForPackage(ctx context.Context, cfg *devtools.Settings, version string) error {
	return extractAgentCoreForPackageWith(ctx, cfg, version, devtools.AgentCoreProjectName, "core")
}

func extractAgentEDRCoreForPackage(ctx context.Context, cfg *devtools.Settings, version string) error {
	return extractAgentCoreForPackageWith(ctx, cfg, version, devtools.AgentEDRCoreProjectName, "core-edr")
}

// extractAgentCoreForPackageWith extracts a core archive identified by projectName into
// build/<baseDirName>/extracted/<goos>-<arch>/ so that packages.yml file entries can source
// from those paths.
func extractAgentCoreForPackageWith(ctx context.Context, cfg *devtools.Settings, version string, projectName string, baseDirName string) error {
	components, err := packaging.Components()
	if err != nil {
		return fmt.Errorf("retrieving defined components: %w", err)
	}
	elasticAgentCoreComponents := packaging.FilterComponents(components, packaging.WithProjectName(projectName), packaging.WithFIPS(cfg.Build.FIPSBuild))
	if len(elasticAgentCoreComponents) != 1 {
		return fmt.Errorf(
			"found an unexpected number of %s components (should be 1) [projectName: %q, fips: %v]: %v",
			projectName,
			projectName,
			cfg.Build.FIPSBuild,
			elasticAgentCoreComponents,
		)
	}
	elasticAgentCoreComponent := elasticAgentCoreComponents[0]
	platforms := cfg.GetPlatforms().Names()

	repositoryRoot := cfg.ElasticBeatsDir
	downloadDir := filepath.Join(repositoryRoot, "build", baseDirName)

	var coreDownloadDir string
	switch cfg.Packaging.CoreSource {
	case devtools.CoreSourceManifest:
		// Download the artifacts from the manifest response with the buildID at <downloadDir>/<buildID>
		coreDownloadDir = filepath.Join(downloadDir, cfg.Packaging.Manifest.BuildID)
		_, err = downloadDRAArtifacts(ctx, cfg.Packaging.Manifest, version, coreDownloadDir, platforms, elasticAgentCoreComponent)
		if err != nil {
			return fmt.Errorf("downloading %s artifacts: %w", projectName, err)
		}
	default:
		// CoreSourceLocal (and the empty zero value, which callers outside
		// Package may leave unset): use the packages written by
		// PackageAgentCore/PackageAgentEDRCore into build/distributions.
		coreDownloadDir = filepath.Join(repositoryRoot, "build", "distributions")
	}

	// Create extracted director, ensure it doesn't exist.
	const extractionSubdir = "extracted"
	extractDir := filepath.Join(downloadDir, extractionSubdir)
	_ = os.RemoveAll(extractDir) // ignore error

	// place the artifacts where the package.yml expects them (in 'build/<baseDirName>/extracted/{{.GOOS}}-{{.Platform.Arch}}')
	for _, platform := range platforms {
		if !elasticAgentCoreComponent.SupportsPlatform(platform) {
			continue
		}
		expectedPackageName := elasticAgentCoreComponent.GetPackageName(version, platform)

		// uncompress the archive first
		artifactFile := filepath.Join(coreDownloadDir, expectedPackageName)
		log.Printf("extracting artifact from %q into %q", artifactFile, extractDir)
		err = devtools.Extract(artifactFile, extractDir)
		if err != nil {
			return fmt.Errorf("extracting %q: %w", artifactFile, err)
		}

		// rename this directory to match the format expected by the core_source packaging target
		// this is 'build/<baseDirName>/extracted/{{.GOOS}}-{{.Platform.Arch}}' in the repository
		targetArtifactName := elasticAgentCoreComponent.GetRootDir(version, platform)
		srcDir := filepath.Join(extractDir, targetArtifactName)
		dstDir := filepath.Join(extractDir, strings.Replace(platform, "/", "-", 1))
		_ = os.RemoveAll(dstDir) // ignore error, just can't exist before the rename
		log.Printf("renaming %q to %q", srcDir, dstDir)
		err := os.Rename(srcDir, dstDir)
		if err != nil {
			return fmt.Errorf("failed renaming %q to %q: %w", srcDir, dstDir, err)
		}
	}

	return nil
}

// Helper that wraps the fetchBinaryFromArtifactsApi in a way that is compatible with the errgroup.Go() function.
// Ensures the arguments are captured by value before starting the goroutine.
func downloadBinary(ctx context.Context, project string, packageName string, binary string, platform string, version string, targetPath string) func() error {
	return func() error {
		_, err := downloads.FetchProjectBinary(ctx, project, packageName, binary, version, 3, false, targetPath, true)
		if err != nil {
			return fmt.Errorf("FetchProjectBinary failed for %s on %s: %w", binary, platform, err)
		}

		fmt.Printf("Done downloading %s into %s\n", packageName, targetPath)
		return nil
	}
}

func appendComponentChecksums(versionedDropPath string, checksums map[string]string) error {
	// for each spec file checksum calculate binary checksum as well
	for file := range checksums {
		if !strings.HasSuffix(file, devtools.ComponentSpecFileSuffix) {
			continue
		}

		componentFile := strings.TrimSuffix(file, devtools.ComponentSpecFileSuffix)
		if strings.HasPrefix(filepath.Base(versionedDropPath), "windows") {
			componentFile += ".exe"
		}
		hash, err := devtools.GetSHA512Hash(filepath.Join(versionedDropPath, componentFile))
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf(">>> Computing hash for %q failed: %s\n", componentFile, err)
			return fmt.Errorf("cannot generate SHA512 for %q: %w", componentFile, err)
		} else if err != nil {
			return err
		}

		checksums[componentFile] = hash
	}

	content, err := yamlChecksum(checksums)
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(versionedDropPath, checksumFilename), content, 0o644)
}

// movePackagesToArchive Create archive folder and move any pre-existing artifacts into it.
func movePackagesToArchive(dropPath string, platforms []string, packageVersion string, dependencies []packaging.BinarySpec) string {
	archivePath := filepath.Join(dropPath, "archives")
	if err := os.MkdirAll(archivePath, 0o755); err != nil {
		panic(fmt.Errorf("creating archive dir %q: %w", archivePath, err))
	}

	// move archives to archive path
	matches, err := filepath.Glob(filepath.Join(dropPath, "*tar.gz*"))
	if err != nil {
		panic(err)
	}
	zipMatches, err := filepath.Glob(filepath.Join(dropPath, "*zip*"))
	if err != nil {
		panic(err)
	}
	matches = append(matches, zipMatches...)

	for _, f := range matches {
		for _, pltf := range platforms {
			packageSuffix := manifest.PlatformPackages[pltf]
			if mg.Verbose() {
				log.Printf("--- Evaluating moving dependency %s to archive path %s\n", f, archivePath)
			}
			// if the matched file name does not contain the platform suffix and it's not a platform-independent package, skip it
			if !strings.Contains(f, packageSuffix) && !isPlatformIndependentPackage(f, packageVersion, dependencies) {
				if mg.Verbose() {
					log.Printf("--- Skipped moving dependency %s to archive path\n", f)
				}
				continue
			}

			stat, err := os.Stat(f)
			if os.IsNotExist(err) {
				continue
			} else if err != nil {
				panic(fmt.Errorf("failed stating file: %w", err))
			}

			if stat.IsDir() {
				continue
			}

			targetPath := filepath.Join(archivePath, packageSuffix, filepath.Base(f))
			targetDir := filepath.Dir(targetPath)
			if err := os.MkdirAll(targetDir, 0o750); err != nil {
				fmt.Printf("warning: failed to create directory %s: %s", targetDir, err)
			}

			// Platform-independent packages need to be placed in the archive sub-folders for all platforms, copy instead of moving
			if isPlatformIndependentPackage(f, packageVersion, dependencies) {
				if mg.Verbose() {
					log.Printf("copying %s to %s as it is a platform independent package", f, packageVersion)
				}
				if err := copyFile(f, targetPath); err != nil {
					panic(fmt.Errorf("failed copying file: %w", err))
				}
			} else {
				if err := os.Rename(f, targetPath); err != nil {
					panic(fmt.Errorf("failed renaming file: %w", err))
				}
			}

			if mg.Verbose() {
				log.Printf("--- Moved dependency in archive path %s => %s\n", f, targetPath)
			}
		}
	}

	return archivePath
}

func copyFile(src, dst string) error {
	srcStat, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("stat source file %q: %w", src, err)
	}

	srcF, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("opening source file %q: %w", src, err)
	}
	defer srcF.Close()

	dstF, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, srcStat.Mode()|os.ModePerm)
	if err != nil {
		return fmt.Errorf("opening/creating destination file %q: %w", dst, err)
	}
	defer dstF.Close()

	_, err = io.Copy(dstF, srcF)
	if err != nil {
		return fmt.Errorf("copying file %q to %q: %w", src, dst, err)
	}

	return nil
}

func isPlatformIndependentPackage(f string, packageVersion string, dependencies []packaging.BinarySpec) bool {
	fileBaseName := filepath.Base(f)
	if mg.Verbose() {
		log.Printf("isPlatformIndependentPackage(%s, %s, %v)", f, packageVersion, dependencies)
	}
	for _, spec := range dependencies {
		if mg.Verbose() {
			log.Printf("evaluating if %s is a platform independent package", f)
		}
		packageName := spec.GetPackageName(packageVersion, "")
		// as of now only python wheels packages are platform-independent
		if mg.Verbose() {
			log.Printf("checking expected package name %s against actual file name %s", packageName, fileBaseName)
		}
		if spec.PythonWheel && (fileBaseName == packageName || fileBaseName == packageName+sha512FileExt) {
			if mg.Verbose() {
				log.Printf("%s is a platform independent package", f)
			}
			return true
		}
	}
	if mg.Verbose() {
		log.Printf("%s is NOT a platform independent package", f)
	}
	return false
}

func dockerBuild(tag string) error {
	return sh.Run("docker", "build", "-t", tag, ".")
}

func dockerTag(cfg *devtools.Settings) string {
	tagBase := "elastic-agent"

	commit := dockerCommitHash(cfg)
	if len(commit) > 0 {
		return fmt.Sprintf("%s-%s", tagBase, commit)
	}

	return tagBase
}

func fixOsEnv(k, v string) string {
	switch k {
	case "KIBANA_HOST":
		// network host works in a weird way here
		if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			return strings.Replace(strings.ToLower(v), "localhost", "host.docker.internal", 1)
		}
	}

	return v
}

func buildVars(cfg *devtools.Settings) map[string]string {
	vars := make(map[string]string)

	if cfg.Build.Snapshot {
		vars["github.com/elastic/elastic-agent/internal/pkg/release.snapshot"] = "true"
	}

	if cfg.Build.FIPSBuild {
		vars["github.com/elastic/elastic-agent/internal/pkg/release.fips"] = "true"
	}

	if cfg.Build.DevBuild {
		vars["github.com/elastic/elastic-agent/internal/pkg/release.allowEmptyPgp"] = "true"
		vars["github.com/elastic/elastic-agent/internal/pkg/release.allowUpgrade"] = "true"
	}

	return vars
}

func injectBuildVars(cfg *devtools.Settings, m map[string]string) {
	for k, v := range buildVars(cfg) {
		m[k] = v
	}
}

func yamlChecksum(checksums map[string]string) ([]byte, error) {
	filesMap := make(map[string][]checksumFile)
	files := make([]checksumFile, 0, len(checksums))
	for file, checksum := range checksums {
		files = append(files, checksumFile{
			Name:     file,
			Checksum: checksum,
		})
	}

	filesMap["files"] = files
	return yaml.Marshal(filesMap)
}

type checksumFile struct {
	Name     string `yaml:"name"`
	Checksum string `yaml:"sha512"`
}

// Ironbank packages elastic-agent for the IronBank distribution, relying on the
// binaries having already been built.
//
// Snapshot builds are the default; use SNAPSHOT=false to build a release package.
func Ironbank(ctx context.Context) error {
	fmt.Println("--- Package Ironbank distribution")
	if runtime.GOARCH != "amd64" {
		fmt.Printf(">> IronBank images are only supported for amd64 arch (%s is not supported)\n", runtime.GOARCH)
		return nil
	}
	cfg := devtools.SettingsFromContext(ctx)
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	cfg, err = cfg.WithManifestInfo(ctx)
	if err != nil {
		return fmt.Errorf("failed downloading manifest: %w", err)
	}
	if err := prepareIronbankBuild(cfg); err != nil {
		return fmt.Errorf("failed to prepare the IronBank context: %w", err)
	}
	if err := saveIronbank(cfg); err != nil {
		return fmt.Errorf("failed to save artifacts for IronBank: %w", err)
	}
	return nil
}

func saveIronbank(cfg *devtools.Settings) error {
	fmt.Println(">> saveIronbank: save the IronBank container context.")

	ironbank := getIronbankContextName(cfg)
	buildDir := filepath.Join("build", ironbank)
	if _, err := os.Stat(buildDir); os.IsNotExist(err) {
		return fmt.Errorf("cannot find the folder with the ironbank context: %w", err)
	}

	if _, err := os.Stat(devtools.DistributionsDir); os.IsNotExist(err) {
		err := os.MkdirAll(devtools.DistributionsDir, 0o750)
		if err != nil {
			return fmt.Errorf("cannot create folder for docker artifacts: %w", err)
		}
	}

	// change dir to the buildDir location where the ironbank folder exists
	// this will generate a tar.gz without some nested folders.
	wd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getting current working directory: %w", err)
	}
	if err := os.Chdir(buildDir); err != nil {
		return fmt.Errorf("changing directory to %q: %w", buildDir, err)
	}
	defer func() {
		if err := os.Chdir(wd); err != nil {
			fmt.Printf("WARNING: failed to restore working directory to %q: %v\n", wd, err)
		}
	}()

	// move the folder to the parent folder, there are two parent folder since
	// buildDir contains a two folders dir.
	tarGzFile := filepath.Join("..", "..", devtools.DistributionsDir, ironbank+".tar.gz")

	// Save the build context as tar.gz artifact
	if err := devtools.Tar("./", tarGzFile); err != nil {
		return fmt.Errorf("cannot compress the tar.gz file: %w", err)
	}

	if err := devtools.CreateSHA512File(tarGzFile); err != nil {
		return fmt.Errorf("failed to create .sha512 file: %w", err)
	}

	return nil
}

func getIronbankContextName(cfg *devtools.Settings) string {
	ver := cfg.AgentPackageVersion()
	defaultBinaryName := "{{.Name}}-ironbank-{{.Version}}{{if .Snapshot}}-SNAPSHOT{{end}}"
	outputDir, _ := devtools.Expand(cfg, defaultBinaryName+"-docker-build-context", map[string]interface{}{
		"Name":    "elastic-agent",
		"Version": ver,
	})
	return outputDir
}

// ironbankResource holds the download URL and sha256 hash for a binary
// resource listed in hardening_manifest.yaml.tmpl.
type ironbankResource struct {
	URL    string
	SHA256 string
}

// ironbankResourcesFromManifest parses hardening_manifest.yaml.tmpl and
// returns the resource info keyed by filename. Template expressions ({{ … }})
// are stripped before parsing so the YAML is well-formed.
func ironbankResourcesFromManifest(manifestPath string) (map[string]ironbankResource, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}

	// Strip Go template expressions so the file parses as plain YAML.
	stripped := regexp.MustCompile(`\{\{[^}]*\}\}`).ReplaceAll(raw, []byte("tmpl"))

	var manifest struct {
		Resources []struct {
			Filename   string `yaml:"filename"`
			URL        string `yaml:"url"`
			Validation struct {
				Type  string `yaml:"type"`
				Value string `yaml:"value"`
			} `yaml:"validation"`
		} `yaml:"resources"`
	}
	if err := yaml.Unmarshal(stripped, &manifest); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", manifestPath, err)
	}

	resources := make(map[string]ironbankResource, len(manifest.Resources))
	for _, r := range manifest.Resources {
		if r.Validation.Type == "sha256" {
			resources[r.Filename] = ironbankResource{URL: r.URL, SHA256: r.Validation.Value}
		}
	}
	return resources, nil
}

// addIronbankResources adds tinit and jq to the build context of every ironbank
// Docker variant spec. Ironbank supplies these through the hardening manifest;
// the public CI build has no such step, so they are downloaded and verified here
// from the same manifest, which stays their only definition. The download runs
// when the spec is evaluated, so only builds that include the flavor fetch them.
func addIronbankResources(specs []devtools.OSPackageArgs) error {
	manifestPath := filepath.Join("dev-tools", "packaging", "templates", "ironbank", "hardening_manifest.yaml.tmpl")
	resources, err := ironbankResourcesFromManifest(manifestPath)
	if err != nil {
		return err
	}
	for _, name := range []string{"tinit", "jq"} {
		if resources[name].URL == "" || len(resources[name].SHA256) < 12 {
			return fmt.Errorf("%s: no sha256-validated %q resource found", manifestPath, name)
		}
	}
	for i := range specs {
		if specs[i].Spec.DockerVariant != devtools.Ironbank {
			continue
		}
		if specs[i].Spec.Files == nil {
			specs[i].Spec.Files = map[string]devtools.PackageFile{}
		}
		for _, name := range []string{"tinit", "jq"} {
			resource := resources[name]
			dir := filepath.Join("build", "ironbank-resources", resource.SHA256[:12])
			// The target is relative to the "beat" directory of the docker build
			// context; "../" places the file at the context root, where the
			// Ironbank Dockerfile expects it, instead of inside the agent payload.
			specs[i].Spec.Files["../"+name] = devtools.PackageFile{
				Source: filepath.Join(dir, name),
				Dep: func(devtools.PackageSpec) error {
					return fetchIronbankResource(dir, name, resource)
				},
			}
		}
	}
	return nil
}

// fetchIronbankResource downloads r into dir/name and verifies its sha256. It
// does nothing if a verified copy is already there.
func fetchIronbankResource(dir, name string, r ironbankResource) error {
	dst := filepath.Join(dir, name)
	if existing, err := os.ReadFile(dst); err == nil {
		if sum := sha256.Sum256(existing); hex.EncodeToString(sum[:]) == r.SHA256 {
			return nil
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fmt.Printf(">> downloading %s from %s\n", name, r.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", r.URL, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("downloading %s: %w", r.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading %s: unexpected status %s", r.URL, resp.Status)
	}

	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, hash), resp.Body); err != nil {
		tmp.Close()
		return fmt.Errorf("downloading %s: %w", r.URL, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != r.SHA256 {
		return fmt.Errorf("%s: sha256 mismatch: got %s, want %s (from hardening_manifest.yaml.tmpl)", r.URL, got, r.SHA256)
	}
	// Executable, and preserved when copied into the docker build context.
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func prepareIronbankBuild(cfg *devtools.Settings) error {
	fmt.Println(">> prepareIronbankBuild: prepare the IronBank container context.")
	buildDir := filepath.Join("build", getIronbankContextName(cfg))
	templatesDir := filepath.Join("dev-tools", "packaging", "templates", "ironbank")

	data := map[string]interface{}{
		"MajorMinor": majorMinor(cfg),
		// Dockerfile.tmpl is shared with the public CI variant; the template
		// engine rejects missing keys, so this must be defined here.
		"public_build": false,
	}

	err := filepath.WalkDir(templatesDir, func(path string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			target := strings.TrimSuffix(
				filepath.Join(buildDir, filepath.Base(path)),
				".tmpl",
			)

			err := devtools.ExpandFile(cfg, path, target, data)
			if err != nil {
				return fmt.Errorf("expanding template '%s' to '%s': %w", path, target, err)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("cannot create templates for the IronBank: %w", err)
	}

	// copy files
	sourcePath := filepath.Join("dev-tools", "packaging", "files", "ironbank")
	if err := devtools.Copy(sourcePath, buildDir); err != nil {
		return fmt.Errorf("cannot create files for the IronBank: %w", err)
	}
	return nil
}

func majorMinor(cfg *devtools.Settings) string {
	if v := cfg.AgentPackageVersion(); v != "" {
		parts := strings.SplitN(v, ".", 3)
		return parts[0] + "." + parts[1]
	}
	return ""
}

// Clean cleans up the integration testing leftovers
func (Integration) Clean(ctx context.Context) error {
	fmt.Println("--- Clean mage artifacts")
	_ = os.RemoveAll(".agent-testing")

	_, err := os.Stat(".integration-cache")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println(">>> No .integration-cache found; nothing to clean via the runner (orphaned VMs or stacks will not be touched)")
			return nil
		}
		return err
	}
	fmt.Println(">>> Found .integration-cache; running runner.Clean")

	cfg := devtools.SettingsFromContext(ctx)

	// Detect provisioners from saved state when they are not explicitly selected,
	// so cleanup reconstructs the same provisioners that created the resources.
	if state, stateErr := readFrameworkState(); stateErr == nil {
		if cfg.IntegrationTest.InstanceProvisioner == "" && len(state.Instances) > 0 {
			detected := state.Instances[0].Provisioner
			fmt.Printf(">>> Detected instance provisioner from state: %s\n", detected)
			cfg = cfg.WithInstanceProvisioner(detected)
		}
		if cfg.IntegrationTest.StackProvisioner == "" && len(state.Stacks) > 0 {
			detected := state.Stacks[0].Provisioner
			fmt.Printf(">>> Detected stack provisioner from state: %s\n", detected)
			cfg = cfg.WithStackProvisioner(detected)
		}
	}

	r, err := createTestRunner(ctx, cfg, false, "", "")
	if err != nil {
		return fmt.Errorf("error creating test runner: %w", err)
	}
	err = r.Clean()
	if err != nil {
		return fmt.Errorf("error running clean: %w", err)
	}
	if err := os.RemoveAll(".integration-cache"); err != nil {
		return fmt.Errorf("error removing integration cache: %w", err)
	}
	fmt.Println(">>> runner.Clean completed")
	return nil
}

// Check checks that integration tests are using define.Require
func (Integration) Check() error {
	fmt.Println(">> check: Checking for define.Require in integration tests")
	return errors.Join(
		define.ValidateDir("testing/integration/ess"),
		define.ValidateDir("testing/integration/serverless"),
		define.ValidateDir("testing/integration/leak"),
		define.ValidateDir("testing/integration/k8s"),
	)
}

// Local runs only the integration tests that support local mode
// it takes as argument the test name to run or all if we want to run them all.
func (Integration) Local(ctx context.Context, testName string) error {
	cfg := devtools.SettingsFromContext(ctx)
	if shouldBuildAgent(cfg) {
		// need only local package for current platform
		cfg = cfg.WithPlatformFilter(fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH))
		ctx = devtools.ContextWithSettings(ctx, cfg)
		mg.CtxDeps(ctx, Package)
	}
	mg.Deps(Build.TestFakeComponent)

	// clean the .agent-testing/local so this run will use the latest build
	_ = os.RemoveAll(".agent-testing/local")

	// These tests run in-process on this host where a human is watching, so default
	// to streaming each test's progress live instead of gotestsum's quiet mode
	// (which prints nothing until a package finishes). A host-set value wins.
	if os.Getenv("GOTESTSUM_FORMAT") == "" {
		os.Setenv("GOTESTSUM_FORMAT", "standard-verbose")
	}

	cfg = cfg.WithInstanceProvisioner(local.Name)
	ctx = devtools.ContextWithSettings(ctx, cfg)

	singleTest := testName
	if singleTest == "all" {
		singleTest = ""
	}
	failedCount, err := integRunnerOnce(ctx, false, "./testing/integration/...", singleTest)
	if err != nil {
		return err
	}
	if failedCount > 0 {
		os.Exit(1)
	}
	return nil
}

// Auth authenticates users who run it to various IaaS CSPs and ESS
func (Integration) Auth(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	if err := authGCP(ctx, cfg); err != nil {
		return fmt.Errorf("unable to authenticate to GCP: %w", err)
	}
	fmt.Println("✔️  GCP authentication successful")

	// TODO: Authenticate user to AWS

	// TODO: Authenticate user to Azure

	if err := authESS(ctx); err != nil {
		return fmt.Errorf("unable to authenticate to ESS: %w", err)
	}
	fmt.Println("✔️  ESS authentication successful")

	return nil
}

// Test runs integration tests on remote hosts
func (Integration) Test(ctx context.Context) error {
	return integRunner(ctx, "testing/integration/ess", false, "")
}

// Matrix runs integration tests on a matrix of all supported remote hosts
func (Integration) Matrix(ctx context.Context) error {
	return integRunner(ctx, "testing/integration/ess", true, "")
}

// Single runs single integration test on remote host
func (Integration) Single(ctx context.Context, testName string) error {
	return integRunner(ctx, "testing/integration/ess", false, testName)
}

// TestServerless runs the integration tests defined in testing/integration/serverless
func (i Integration) TestServerless(ctx context.Context) error {
	return i.testServerless(ctx, false, "")
}

// TestServerlessSingle runs a single integration test defined in testing/integration/serverless
func (i Integration) TestServerlessSingle(ctx context.Context, testName string) error {
	return i.testServerless(ctx, false, testName)
}

func (i Integration) testServerless(ctx context.Context, matrix bool, testName string) error {
	cfg := devtools.SettingsFromContext(ctx).WithStackProvisioner("serverless")
	ctx = devtools.ContextWithSettings(ctx, cfg)
	return integRunner(ctx, "testing/integration/serverless", matrix, testName)
}

// TestKubernetes runs the integration tests defined in testing/integration/k8s.
func (i Integration) TestKubernetes(ctx context.Context) error {
	return i.testKubernetes(ctx, false, "")
}

// TestKubernetesSingle runs a single integration test defined in testing/integration/k8s
func (i Integration) TestKubernetesSingle(ctx context.Context, testName string) error {
	return i.testKubernetes(ctx, false, testName)
}

// TestKubernetesMatrix runs a matrix of integration tests defined in testing/integration/k8s
func (i Integration) TestKubernetesMatrix(ctx context.Context) error {
	return i.testKubernetes(ctx, true, "")
}

func (i Integration) testKubernetes(ctx context.Context, matrix bool, testName string) error {
	mg.Deps(Integration.BuildKubernetesTestData)
	cfg := devtools.SettingsFromContext(ctx).WithTestGroups("kubernetes")
	ctx = devtools.ContextWithSettings(ctx, cfg)
	return integRunner(ctx, "testing/integration/k8s", matrix, testName)
}

// BuildKubernetesTestData builds the test data required to run k8s integration tests
func (Integration) BuildKubernetesTestData(ctx context.Context) error {
	// build the dependencies for the elastic-agent helm chart
	mg.Deps(Helm.BuildDependencies)

	// download opentelemetry-kube-stack helm chart
	kubeStackHelmChartTargetPath := filepath.Join("testing", "integration", "k8s", k8s.KubeStackChartPath)
	if err := os.RemoveAll(kubeStackHelmChartTargetPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %q: %w", kubeStackHelmChartTargetPath, err)
	}

	kubeStackHelmChartTargetDir := filepath.Dir(kubeStackHelmChartTargetPath)
	downloadedKubeStackHelmChartPath, err := devtools.DownloadFile(k8s.KubeStackChartURL, kubeStackHelmChartTargetDir)
	if err != nil {
		return fmt.Errorf("failed to download opentelemetry-kube-stack helm chart %q: %w", k8s.KubeStackChartURL, err)
	}
	if err := devtools.Extract(downloadedKubeStackHelmChartPath, kubeStackHelmChartTargetDir); err != nil {
		return fmt.Errorf("failed to extract opentelemetry-kube-stack helm chart %q: %w", downloadedKubeStackHelmChartPath, err)
	}
	if err := os.Remove(downloadedKubeStackHelmChartPath); err != nil {
		return fmt.Errorf("failed to remove downloaded opentelemetry-kube-stack helm chart %q: %w", downloadedKubeStackHelmChartPath, err)
	}

	// render elastic-agent-standalone kustomize
	for _, kustomize := range []struct {
		overlay []string
		target  string
	}{
		{
			overlay: []string{"deploy", "kubernetes", "elastic-agent-kustomize", "default", "elastic-agent-standalone"},
			target:  k8s.AgentKustomizePath,
		},
		{
			overlay: []string{"deploy", "kubernetes", "elastic-agent-kustomize", "openshift", "default", "elastic-agent-standalone"},
			target:  k8s.AgentKustomizeOpenShiftPath,
		},
	} {
		kustomizeYaml, err := kubernetes.RenderKustomize(ctx, filepath.Join(kustomize.overlay...))
		if err != nil {
			return fmt.Errorf("failed to render kustomize %q: %w", filepath.Join(kustomize.overlay...), err)
		}
		if err := os.WriteFile(filepath.Join("testing", "integration", "k8s", kustomize.target), kustomizeYaml, 0o644); err != nil {
			return fmt.Errorf("failed to write %q: %w", kustomize.target, err)
		}
	}

	return nil
}

// UpdateVersions runs an update on the `.agent-versions.yml` fetching
// the latest version list from the artifact API.
func (Integration) UpdateVersions(ctx context.Context) error {
	agentVersion, err := version.ParseVersion(bversion.Agent)
	if err != nil {
		return fmt.Errorf("failed to parse agent version %s: %w", bversion.Agent, err)
	}

	// maxSnapshots is the maximum number of snapshots from
	// releases branches we want to include in the snapshot list
	maxSnapshots := 2

	branches, err := git.GetReleaseBranches(ctx)
	if err != nil {
		return fmt.Errorf("failed to list release branches: %w", err)
	}

	// limit the number of snapshot branches to the maxSnapshots
	targetSnapshotBranches := branches[:maxSnapshots]
	var ltsBranches []string

	// if we have a newer version of the agent, we want to include the latest snapshot from 8.19 LTS branch
	if agentVersion.Major() > 8 || agentVersion.Major() == 8 && agentVersion.Minor() > 19 {
		// order is important
		ltsBranches = []string{"8.19"}
	}

	// need to include the LTS branches, sort them and remove duplicates
	targetSnapshotBranches = append(targetSnapshotBranches, ltsBranches...)
	sort.Slice(targetSnapshotBranches, git.Less(targetSnapshotBranches))
	targetSnapshotBranches = slices.Compact(targetSnapshotBranches)

	// uncomment if want to have the current version snapshot on the list as well
	// branches = append([]string{"master"}, branches...)

	reqs := upgradetest.VersionRequirements{
		UpgradeToVersion: bversion.Agent,
		CurrentMajors:    1,
		PreviousMinors:   2,
		PreviousMajors:   2,
		SnapshotBranches: targetSnapshotBranches,
	}
	b, _ := json.MarshalIndent(reqs, "", "  ")
	fmt.Println(string(b))

	pvc := pv.NewProductVersionsClient()
	sc := snapshots.NewSnapshotsClient()
	versions, err := upgradetest.FetchUpgradableVersions(ctx, pvc, sc, reqs)
	if err != nil {
		return fmt.Errorf("failed to fetch upgradable versions: %w", err)
	}

	versionFileData := upgradetest.AgentVersions{
		TestVersions: versions,
	}
	file, err := os.OpenFile(upgradetest.AgentVersionsFilename, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open %s for write: %w", upgradetest.AgentVersionsFilename, err)
	}
	defer file.Close()

	// Write header
	header := "# This file is generated automatically. Please do not manually edit it.\n\n" +
		"# The testVersions list in this file specifies Elastic Agent versions to be used as\n" +
		"# the starting (pre-upgrade) or ending (post-upgrade) versions of Elastic Agent in\n" +
		"# upgrade integration tests.\n\n"

	if _, err := io.WriteString(file, header); err != nil {
		return fmt.Errorf("failed to write header to %s: %w", upgradetest.AgentVersionsFilename, err)
	}

	encoder := yaml.NewEncoder(file)
	encoder.SetIndent(2)
	err = encoder.Encode(versionFileData)
	if err != nil {
		return fmt.Errorf("failed to encode YAML to file %s: %w", upgradetest.AgentVersionsFilename, err)
	}
	return nil
}

// UpdatePackageVersion update the file that contains the latest available snapshot version
func (Integration) UpdatePackageVersion(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	currentReleaseBranch, err := git.GetCurrentReleaseBranch(ctx)
	if err != nil {
		return fmt.Errorf("failed to identify the current release branch: %w", err)
	}

	branchInformation, err := findLatestBuildForBranch(ctx, baseURLForSnapshotDRA, currentReleaseBranch)
	if err != nil {
		return fmt.Errorf("failed to get latest build for branch %q: %w", currentReleaseBranch, err)
	}

	// If a release is available with the same core version as the latest snapshot, use the release. This can
	// happen after a new release, before a stack snapshot is available. In that event, older snapshots might not be
	// available.
	var stackVersion, stackBuildId string
	releasesResponse, err := devtools.FetchStackReleases(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch stack releases: %w", err)
	}
	latestReleaseForBranch := releasesResponse.GetLatestPatchForMinor(currentReleaseBranch)
	if latestReleaseForBranch != nil && strings.HasPrefix(branchInformation.Version, latestReleaseForBranch.Version) {
		stackVersion = latestReleaseForBranch.Version
		stackBuildId = ""
	} else {
		stackVersion = branchInformation.Version
		stackBuildId = fmt.Sprintf("%s-SNAPSHOT", branchInformation.BuildID)
	}

	err = devtools.UpdatePackageVersion(
		cfg,
		branchInformation.Version,
		branchInformation.BuildID,
		stackVersion,
		stackBuildId,
		branchInformation.ManifestURL,
		branchInformation.SummaryURL,
	)
	if err != nil {
		return fmt.Errorf("failed to write package version: %w", err)
	}

	packageVersionBytes, err := os.ReadFile(devtools.PackageVersionFilename)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}
	fmt.Println(string(packageVersionBytes))

	return nil
}

var stateDir = ".integration-cache"

// readFrameworkState reads the state file from the integration test framework
func readFrameworkState() (runner.State, error) {
	stateFilePath := ".integration-cache/state.yml"
	data, err := os.ReadFile(stateFilePath)
	if err != nil {
		return runner.State{}, fmt.Errorf("could not read state file %q: %w", stateFilePath, err)
	}

	state := runner.State{}
	if err := yaml.Unmarshal(data, &state); err != nil {
		return runner.State{}, fmt.Errorf("failed unmarshal state file %s: %w", stateFilePath, err)
	}

	return state, nil
}

func listInstances() (string, []runner.StateInstance, error) {
	builder := strings.Builder{}
	state, err := readFrameworkState()
	if err != nil {
		return "", []runner.StateInstance{}, fmt.Errorf("could not read state file: %w", err)
	}

	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return "", []runner.StateInstance{}, fmt.Errorf("cannot get absolute path from state directory '%s': %w", stateDir, err)
	}

	for i, vm := range state.Instances {
		isGCP := vm.Provisioner != "multipass"

		t := table.NewWriter()
		t.AppendRows([]table.Row{
			{"#", i},
			{"Provisioner", vm.Provisioner},
			{"Name", vm.Name},
			{"ID", vm.ID},
		})

		if isGCP {
			t.AppendRow(table.Row{"Instance ID", vm.Internal["instance_id"]})
		}

		t.AppendRows([]table.Row{
			{"IP", vm.IP},
			{"Private Key", filepath.Join(absStateDir, "id_rsa")},
			{"Public Key", filepath.Join(absStateDir, "id_rsa.pub")},
			{"SSH connection", fmt.Sprintf(`ssh -i %s %s@%s`, filepath.Join(absStateDir, "id_rsa"), vm.Username, vm.IP)},
		})

		if isGCP {
			t.AppendRow(table.Row{"GCP Link", fmt.Sprintf("https://console.cloud.google.com/compute/instancesDetail/zones/us-central1-a/instances/%s", vm.Internal["instance_id"])})
		}

		builder.WriteString(t.Render())
		builder.WriteString("\n")
	}

	return builder.String(), state.Instances, nil
}

func listStacks() (string, error) {
	builder := strings.Builder{}

	state, err := readFrameworkState()
	if err != nil {
		return "", fmt.Errorf("could not read state file: %w", err)
	}

	for i, stack := range state.Stacks {
		t := table.NewWriter()
		t.AppendRows([]table.Row{
			{"#", i},
			{"Type", stack.Provisioner},
		})

		switch stack.Provisioner {
		case "serverless":
			t.AppendRow(table.Row{"Project ID", stack.Internal["deployment_id"]})
		case "stateful":
			t.AppendRow(table.Row{"Deployment ID", stack.Internal["deployment_id"]})
		}
		t.AppendRows([]table.Row{
			{"Elasticsearch URL", stack.Elasticsearch},
			{"Kibana", stack.Kibana},
			{"Integrations Server", stack.IntegrationsServer},
			{"Username", stack.Username},
			{"Password", stack.Password},
		})
		builder.WriteString(t.Render())
		builder.WriteString("\n")
	}

	return builder.String(), nil
}

func askForVM() (runner.StateInstance, error) {
	vms, instances, err := listInstances()
	if err != nil {
		return runner.StateInstance{}, fmt.Errorf("cannot list VMs: %w", err)
	}
	fmt.Fprint(os.Stderr, vms)

	if len(instances) == 1 {
		fmt.Fprintln(os.Stderr, "There is only one VM, auto-selecting it")
		return instances[0], nil
	}

	id := 0
	fmt.Fprint(os.Stderr, "Instance number: ")
	if _, err := fmt.Scanf("%d", &id); err != nil {
		return runner.StateInstance{}, fmt.Errorf("could not read instance number: %w", err)
	}

	if id >= len(instances) {
		return runner.StateInstance{}, fmt.Errorf("invalid stack number, it must be between 0 and %d", len(instances)-1)
	}

	return instances[id], nil
}

func askForStack() (tcommon.Stack, error) {
	mg.Deps(Integration.Stacks)

	state, err := readFrameworkState()
	if err != nil {
		return tcommon.Stack{}, fmt.Errorf("could not read state file: %w", err)
	}

	if len(state.Stacks) == 1 {
		fmt.Println("There is only one Stack, auto-selecting it")
		return state.Stacks[0], nil
	}

	id := 0
	fmt.Print("Stack number: ")
	if _, err := fmt.Scanf("%d", &id); err != nil {
		return tcommon.Stack{}, fmt.Errorf("cannot read Stack number: %w", err)
	}

	if id >= len(state.Stacks) {
		return tcommon.Stack{}, fmt.Errorf("invalid stack number, it must be between 0 and %d", len(state.Stacks)-1)
	}

	return state.Stacks[id], nil
}

func generateEnvFile(stack tcommon.Stack) error {
	if err := writeEnvFile("./env.sh", func(w io.Writer) error {
		if _, err := fmt.Fprintf(w, "export ELASTICSEARCH_HOST=\"%s\"\n", stack.Elasticsearch); err != nil {
			return fmt.Errorf("write ELASTICSEARCH_HOST: %w", err)
		}
		if _, err := fmt.Fprintf(w, "export ELASTICSEARCH_USERNAME=\"%s\"\n", stack.Username); err != nil {
			return fmt.Errorf("write ELASTICSEARCH_USERNAME: %w", err)
		}
		if _, err := fmt.Fprintf(w, "export ELASTICSEARCH_PASSWORD=\"%s\"\n", stack.Password); err != nil {
			return fmt.Errorf("write ELASTICSEARCH_PASSWORD: %w", err)
		}

		if _, err := fmt.Fprintf(w, "export KIBANA_HOST=\"%s\"\n", stack.Kibana); err != nil {
			return fmt.Errorf("write KIBANA_HOST: %w", err)
		}
		if _, err := fmt.Fprintf(w, "export KIBANA_USERNAME=\"%s\"\n", stack.Username); err != nil {
			return fmt.Errorf("write KIBANA_USERNAME: %w", err)
		}
		if _, err := fmt.Fprintf(w, "export KIBANA_PASSWORD=\"%s\"\n", stack.Password); err != nil {
			return fmt.Errorf("write KIBANA_PASSWORD: %w", err)
		}

		if _, err := fmt.Fprintf(w, "export ELASTIC_APM_SERVER_URL=\"%s\"\n", stack.IntegrationsServer); err != nil {
			return fmt.Errorf("write ELASTIC_APM_SERVER_URL: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	if runtime.GOOS != "windows" {
		return nil
	}

	return writeEnvFile("./env.ps1", func(w io.Writer) error {
		if _, err := fmt.Fprintf(w, "$env:ELASTICSEARCH_HOST=\"%s\"\n", stack.Elasticsearch); err != nil {
			return fmt.Errorf("write ELASTICSEARCH_HOST: %w", err)
		}
		if _, err := fmt.Fprintf(w, "$env:ELASTICSEARCH_USERNAME=\"%s\"\n", stack.Username); err != nil {
			return fmt.Errorf("write ELASTICSEARCH_USERNAME: %w", err)
		}
		if _, err := fmt.Fprintf(w, "$env:ELASTICSEARCH_PASSWORD=\"%s\"\n", stack.Password); err != nil {
			return fmt.Errorf("write ELASTICSEARCH_PASSWORD: %w", err)
		}

		if _, err := fmt.Fprintf(w, "$env:KIBANA_HOST=\"%s\"\n", stack.Kibana); err != nil {
			return fmt.Errorf("write KIBANA_HOST: %w", err)
		}
		if _, err := fmt.Fprintf(w, "$env:KIBANA_USERNAME=\"%s\"\n", stack.Username); err != nil {
			return fmt.Errorf("write KIBANA_USERNAME: %w", err)
		}
		if _, err := fmt.Fprintf(w, "$env:KIBANA_PASSWORD=\"%s\"\n", stack.Password); err != nil {
			return fmt.Errorf("write KIBANA_PASSWORD: %w", err)
		}

		if _, err := fmt.Fprintf(w, "$env:ELASTIC_APM_SERVER_URL=\"%s\"\n", stack.IntegrationsServer); err != nil {
			return fmt.Errorf("write ELASTIC_APM_SERVER_URL: %w", err)
		}
		return nil
	})
}

func writeEnvFile(path string, write func(io.Writer) error) error {
	fileExists := true
	stat, err := os.Stat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cannot stat %q: %w", path, err)
		}
		fileExists = false
	}

	if fileExists {
		bkpName := fmt.Sprintf("%s-%d", path, rand.Int())
		if err := os.Rename(stat.Name(), bkpName); err != nil {
			return fmt.Errorf("cannot create backup for %q: %w", path, err)
		}
		fmt.Printf("%q already existed, it was moved to %q\n", stat.Name(), bkpName)
	}

	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("could not create %q: %w", path, err)
	}
	defer f.Close()

	if err := write(f); err != nil {
		return fmt.Errorf("could not write %q: %w", path, err)
	}

	return nil
}

// PrintState prints details about cloud stacks and VMs
func (Integration) PrintState() {
	fmt.Println("Virtual Machines")
	mg.Deps(Integration.ListInstances)
	fmt.Print("\n\n")
	fmt.Println("Cloud Stacks")
	mg.Deps(Integration.Stacks)
}

// ListInstances lists all VMs in a human readable form, including connection details
func (Integration) ListInstances() error {
	t, _, err := listInstances()
	if err != nil {
		return fmt.Errorf("cannot list VMs: %w", err)
	}

	fmt.Print(t)

	return nil
}

// SSH prints to stdout the SSH command to connect to a VM, a menu is printed to stderr.
func (Integration) SSH() error {
	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return fmt.Errorf("cannot get absolute path from state directory '%s': %w", stateDir, err)
	}

	vm, err := askForVM()
	if err != nil {
		return fmt.Errorf("cannot get VM: %w", err)
	}

	fmt.Printf("ssh -i %s %s@%s\n", filepath.Join(absStateDir, "id_rsa"), vm.Username, vm.IP)
	return nil
}

// Stacks lists all stack deployments in a human readable form
func (Integration) Stacks() error {
	stacks, err := listStacks()
	if err != nil {
		return fmt.Errorf("cannot list stacks: %w", err)
	}

	fmt.Print(stacks)
	return nil
}

// GenerateEnvFile generates 'env.sh' (and 'env.ps1' on Windows) containing envvars to connect to a cloud stack
func (Integration) GenerateEnvFile() error {
	stack, err := askForStack()
	if err != nil {
		return fmt.Errorf("cannot get stack: %w", err)
	}

	if err := generateEnvFile(stack); err != nil {
		return fmt.Errorf("cannot generate env file: %w", err)
	}
	if runtime.GOOS == "windows" {
		fmt.Println("run '. .\\env.ps1' to load the environment variables to your shell")
		return nil
	}
	fmt.Println("run 'source ./env.sh' to load the environment variables to your shell")

	return nil
}

// DeployEnvFile generates and deploys to a VM 'env.sh' containing envvars to connect to a cloud stack
func (Integration) DeployEnvFile() error {
	stack, err := askForStack()
	if err != nil {
		return fmt.Errorf("cannot get stack: %w", err)
	}

	if err := generateEnvFile(stack); err != nil {
		return fmt.Errorf("cannot generate env file: %w", err)
	}

	fullEnvFilepath, err := filepath.Abs("./env.sh")
	if err != nil {
		return fmt.Errorf("cannot get full filepath for env file: %w", err)
	}

	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return fmt.Errorf("cannot get absolute path from state directory '%s': %w", stateDir, err)
	}
	keyFile := filepath.Join(absStateDir, "id_rsa")

	vm, err := askForVM()
	if err != nil {
		return fmt.Errorf("cannot get VM: %w", err)
	}

	cmd := exec.CommandContext(context.Background(), "scp", "-i", keyFile, fullEnvFilepath, fmt.Sprintf("%s@%s:~/env.sh", vm.Username, vm.IP))
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("could not copy env file to VM: %w", err)
	}

	return nil
}

// DeployDebugTools installs all necessary tools to debug tests from a VM
func (Integration) DeployDebugTools() error {
	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return fmt.Errorf("cannot get absolute path from state directory '%s': %w", stateDir, err)
	}
	keyFile := filepath.Join(absStateDir, "id_rsa")

	vm, err := askForVM()
	if err != nil {
		return fmt.Errorf("cannot get VM: %w", err)
	}

	isWindowsVM := strings.Contains(vm.ID, "windows")

	commands := []string{
		fmt.Sprintf("sudo chown -R %s:%s $HOME/go/pkg", vm.Username, vm.Username),
		"go install github.com/go-delve/delve/cmd/dlv@latest",
	}

	if isWindowsVM {
		commands = append(commands,
			"choco install -y git",
			"if exist mage rmdir /s /q mage",
			"if exist elastic-agent rmdir /s /q elastic-agent",
		)
	} else {
		commands = append(commands,
			`echo 'export PATH=$PATH:'"$HOME/go/bin" |sudo tee /root/.bashrc`,
			"rm -rf mage",
			"rm -rf elastic-agent",
			"sudo apt install -y docker.io",
			"sudo systemctl enable --now docker",
			"sudo usermod -aG docker $USER",
		)
	}

	commands = append(commands,
		"git clone https://github.com/magefile/mage",
		"cd mage && go run bootstrap.go",
		"git clone https://github.com/elastic/elastic-agent",
	)

	if isWindowsVM {
		commands = append(commands, "cd elastic-agent && xcopy /s /e /y ..\\agent\\ .\\")
	} else {
		commands = append(commands, "cd elastic-agent && cp -r ~/agent/* ./")
	}

	for _, c := range commands {
		cmd := exec.CommandContext(context.Background(), "ssh", "-i", keyFile, fmt.Sprintf("%s@%s", vm.Username, vm.IP), c)
		cmd.Stdin = os.Stdin
		cmd.Stderr = os.Stderr
		cmd.Stdout = os.Stdout

		if err := cmd.Run(); err != nil {
			return err
		}
	}

	fmt.Println("Delve, Mage have been installed and added to the path")
	fmt.Println("~/elastic-agent")
	return nil
}

// PrepareOnRemote shouldn't be called locally (called on remote host to prepare it for testing)
func (Integration) PrepareOnRemote() {
	mg.Deps(devtools.InstallGoTestTools)
}

// TestForResourceLeaks runs the integration tests defined in testing/integration/leak
func (i Integration) TestForResourceLeaks(ctx context.Context) error {
	return i.testForResourceLeaks(ctx, false, "")
}

// TestForResourceLeaksSingle runs a single integration test defined in testing/integration/leak
func (i Integration) TestForResourceLeaksSingle(ctx context.Context, testName string) error {
	return i.testForResourceLeaks(ctx, false, testName)
}

func (i Integration) testForResourceLeaks(ctx context.Context, matrix bool, testName string) error {
	return integRunner(ctx, "testing/integration/leak", matrix, testName)
}

// TestOnRemote shouldn't be called locally (called on remote host to perform testing)
func (Integration) TestOnRemote(ctx context.Context) error {
	cfg := devtools.SettingsFromContextWithOptions(ctx, devtools.LoadOptions{SkipVCS: true})
	// Default the agent version from .package-version (the repo copy is
	// present on the remote host); an explicit AGENT_VERSION env var wins.
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	mg.Deps(Build.TestFakeComponent)
	version := cfg.IntegrationTest.AgentVersion
	if version == "" {
		return errors.New("AGENT_VERSION environment variable must be set")
	}
	prefix := cfg.IntegrationTest.DefinePrefix
	if prefix == "" {
		return errors.New("TEST_DEFINE_PREFIX environment variable must be set")
	}
	testsStr := cfg.IntegrationTest.DefineTests
	if testsStr == "" {
		return errors.New("TEST_DEFINE_TESTS environment variable must be set")
	}

	var goTestFlags []string
	if cfg.IntegrationTest.GoTestFlags != "" {
		goTestFlags = strings.Split(cfg.IntegrationTest.GoTestFlags, " ")
	}

	tests := strings.Split(testsStr, ",")
	testsByPackage := make(map[string][]string)
	for _, testStr := range tests {
		testsStrSplit := strings.SplitN(testStr, ":", 2)
		if len(testsStrSplit) != 2 {
			return fmt.Errorf("%s is malformated it should be in the format of ${package}:${test_name}", testStr)
		}
		testsForPackage := testsByPackage[testsStrSplit[0]]
		testsForPackage = append(testsForPackage, testsStrSplit[1])
		testsByPackage[testsStrSplit[0]] = testsForPackage
	}
	smallPackageNames := make(map[string]string)
	for packageName := range testsByPackage {
		smallName := filepath.Base(packageName)
		existingPackage, ok := smallPackageNames[smallName]
		if ok {
			return fmt.Errorf("%s package collides with %s, because the base package name is the same", packageName, existingPackage)
		} else {
			smallPackageNames[smallName] = packageName
		}
	}
	for packageName, packageTests := range testsByPackage {
		testPrefix := fmt.Sprintf("%s.%s", prefix, filepath.Base(packageName))
		testName := fmt.Sprintf("remote-%s", testPrefix)
		fileName := fmt.Sprintf("build/TEST-go-%s", testName)
		extraFlags := make([]string, 0, len(goTestFlags)+6)
		if len(goTestFlags) > 0 {
			extraFlags = append(extraFlags, goTestFlags...)
		}
		extraFlags = append(extraFlags, "-test.shuffle", "on",
			"-test.timeout", goIntegTestTimeout.String(), "-test.run", "^("+strings.Join(packageTests, "|")+")$")
		params := devtools.GoTestArgs{
			LogName:         testName,
			OutputFile:      fileName + ".out",
			JUnitReportFile: fileName + ".xml",
			Packages:        []string{packageName},
			Tags:            []string{"integration"},
			ExtraFlags:      extraFlags,
			Env: map[string]string{
				"AGENT_VERSION":      version,
				"TEST_DEFINE_PREFIX": testPrefix,
			},
		}
		err := devtools.GoTest(ctx, params)
		if err != nil {
			return err
		}
	}
	return nil
}

func (Integration) Buildkite(ctx context.Context) error {
	envCfg := devtools.SettingsFromContext(ctx)
	// Default the agent and stack versions from .package-version; explicit
	// AGENT_VERSION / AGENT_STACK_VERSION env vars win.
	envCfg, err := envCfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	goTestFlags := envCfg.IntegrationTest.GoTestFlags
	batches, err := define.DetermineBatches("testing/integration/ess", goTestFlags, "integration")
	if err != nil {
		return fmt.Errorf("failed to determine batches: %w", err)
	}
	agentVersion, agentStackVersion, err := getTestRunnerVersions(envCfg)
	if err != nil {
		return fmt.Errorf("failed to get agent versions: %w", err)
	}
	goVersion := envCfg.GoVersion()

	cfg := tcommon.Config{
		AgentVersion: agentVersion,
		StackVersion: agentStackVersion,
		GOVersion:    goVersion,
		Platforms:    testPlatforms(envCfg),
		Packages:     testPackages(envCfg),
		Groups:       testGroups(envCfg),
		Matrix:       false,
		VerboseMode:  mg.Verbose(),
		TestFlags:    goTestFlags,
	}

	steps, err := buildkite.GenerateSteps(cfg, batches...)
	if err != nil {
		return fmt.Errorf("error generating buildkite steps: %w", err)
	}

	// write output to steps.yaml
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("error getting current working directory: %w", err)
	}
	ymlFilePath := filepath.Join(cwd, "steps.yml")
	file, err := os.Create(ymlFilePath)
	if err != nil {
		return fmt.Errorf("error creating file: %w", err)
	}
	defer file.Close()
	if _, err := file.WriteString(steps); err != nil {
		return fmt.Errorf("error writing to file: %w", err)
	}

	fmt.Printf(">>> Generated buildkite steps written to: %s\n", ymlFilePath)
	return nil
}

func integRunner(ctx context.Context, testDir string, matrix bool, singleTest string) error {
	cfg := devtools.SettingsFromContext(ctx)
	if _, ok := ctx.Deadline(); !ok {
		// If the context doesn't have a timeout (usually via the mage -t option), give it one.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, goProvisionAndTestTimeout)
		defer cancel()
	}

	for {
		failedCount, err := integRunnerOnce(ctx, matrix, testDir, singleTest)
		if err != nil {
			return err
		}
		if failedCount > 0 {
			if hasCleanOnExit(cfg) {
				mg.Deps(Integration.Clean)
			}
			os.Exit(1)
		}
		if !hasRunUntilFailure(cfg) {
			if hasCleanOnExit(cfg) {
				mg.Deps(Integration.Clean)
			}
			return nil
		}
	}
}

func integRunnerOnce(ctx context.Context, matrix bool, testDir string, singleTest string) (int, error) {
	cfg := devtools.SettingsFromContext(ctx)
	// Default the agent and stack versions from .package-version so tests run
	// against the published snapshot build; explicit AGENT_VERSION /
	// AGENT_STACK_VERSION env vars win.
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return 0, fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}
	goTestFlags := cfg.IntegrationTest.GoTestFlags

	batches, err := define.DetermineBatches(testDir, goTestFlags, "integration")
	if err != nil {
		return 0, fmt.Errorf("failed to determine batches: %w", err)
	}
	r, err := createTestRunner(ctx, cfg, matrix, singleTest, goTestFlags, batches...)
	if err != nil {
		return 0, fmt.Errorf("error creating test runner: %w", err)
	}
	results, err := r.Run(ctx)
	if err != nil {
		return 0, fmt.Errorf("error running test: %w", err)
	}
	_ = os.Remove("build/TEST-go-integration.out")
	_ = os.Remove("build/TEST-go-integration.out.json")
	_ = os.Remove("build/TEST-go-integration.xml")
	err = writeFile("build/TEST-go-integration.out", results.Output, 0o644)
	if err != nil {
		return 0, fmt.Errorf("error writing test out file: %w", err)
	}
	err = writeFile("build/TEST-go-integration.out.json", results.JSONOutput, 0o644)
	if err != nil {
		return 0, fmt.Errorf("error writing test out json file: %w", err)
	}
	err = writeFile("build/TEST-go-integration.xml", results.XMLOutput, 0o644)
	if err != nil {
		return 0, fmt.Errorf("error writing test out xml file: %w", err)
	}
	if results.Failures > 0 {
		r.Logger().Logf("Testing completed (%d failures, %d successful)", results.Failures, results.Tests-results.Failures)
	} else {
		r.Logger().Logf("Testing completed (%d successful)", results.Tests)
	}
	r.Logger().Logf("Console output written here: build/TEST-go-integration.out")
	r.Logger().Logf("Console JSON output written here: build/TEST-go-integration.out.json")
	r.Logger().Logf("JUnit XML written here: build/TEST-go-integration.xml")
	r.Logger().Logf("Diagnostic output (if present) here: build/diagnostics")
	return results.Failures, nil
}

func getTestRunnerVersions(cfg *devtools.Settings) (string, string, error) {
	agentStackVersion := cfg.IntegrationTest.AgentStackVersion
	agentVersion := cfg.IntegrationTest.AgentVersion
	if agentVersion == "" {
		agentVersion = cfg.AgentPackageVersion()
		if agentStackVersion == "" {
			// always use snapshot for stack version
			agentStackVersion = fmt.Sprintf("%s-SNAPSHOT", agentVersion)
		}
		if cfg.Build.Snapshot {
			// in the case that SNAPSHOT=true is set in the environment the
			// default version of the agent is used, but as a snapshot build
			agentVersion = fmt.Sprintf("%s-SNAPSHOT", agentVersion)
		}
	}

	if agentStackVersion == "" {
		agentStackVersion = agentVersion
	}

	return agentVersion, agentStackVersion, nil
}

func createTestRunner(ctx context.Context, cfg *devtools.Settings, matrix bool, singleTest string, goTestFlags string, batches ...define.Batch) (*runner.Runner, error) {
	goVersion := cfg.GoVersion()

	agentVersion, agentStackVersion, err := getTestRunnerVersions(cfg)
	if err != nil {
		return nil, err
	}

	agentBuildDir := cfg.IntegrationTest.AgentBuildDir
	if agentBuildDir == "" {
		agentBuildDir = filepath.Join("build", "distributions")
	}
	var instanceProvisioner tcommon.InstanceProvisioner
	instanceProvisionerMode := cfg.IntegrationTest.InstanceProvisioner
	var identifier string
	switch instanceProvisionerMode {
	case "", gcloud.Name:
		serviceTokenPath, ok, err := getGCEServiceTokenPath(cfg)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("GCE service token missing; run 'mage integration:auth'")
		}
		datacenter := cfg.IntegrationTest.GCPDatacenter
		if datacenter == "" {
			// us-central1-a is used because T2A instances required for ARM64 testing are only
			// available in the central regions
			datacenter = "us-central1-a"
		}
		gcloudCfg := gcloud.Config{
			ServiceTokenPath: serviceTokenPath,
			Datacenter:       datacenter,
		}
		instanceProvisioner, err = gcloud.NewProvisioner(gcloudCfg)
		if err != nil {
			return nil, err
		}
		email, err := gcloudCfg.ClientEmail()
		if err != nil {
			return nil, err
		}
		identifier = fmt.Sprintf("at-%s", strings.ReplaceAll(strings.Split(email, "@")[0], ".", "-"))
	case multipass.Name:
		instanceProvisioner = multipass.NewProvisioner()
		identifier = localIdentifier()
	case kind.Name:
		var err error
		instanceProvisioner, err = kind.NewProvisioner()
		if err != nil {
			return nil, err
		}
		identifier = localIdentifier()
	case microshift.Name:
		var err error
		instanceProvisioner, err = microshift.NewProvisioner()
		if err != nil {
			return nil, err
		}
		identifier = localIdentifier()
	case dockerprov.Name:
		instanceProvisioner, err = dockerprov.NewProvisioner()
		if err != nil {
			return nil, err
		}
		identifier = localIdentifier()
	case local.Name:
		instanceProvisioner = local.NewProvisioner()
		identifier = localIdentifier()
	default:
		return nil, fmt.Errorf(
			"INSTANCE_PROVISIONER environment variable must be one of %q, %q, %q, %q, %q, or %q, not %s",
			gcloud.Name,
			multipass.Name,
			kind.Name,
			microshift.Name,
			dockerprov.Name,
			local.Name,
			instanceProvisionerMode,
		)
	}

	// The local stack provisioner runs elastic-package locally and the external one
	// reads an already running stack from the environment, so neither needs ESS
	// credentials; only the cloud (stateful/serverless) provisioners require an API key.
	var provisionCfg ess.ProvisionerConfig
	stackProvisionerMode := cfg.IntegrationTest.StackProvisioner
	if stackProvisionerMode != ess.ProvisionerLocal && stackProvisionerMode != ess.ProvisionerExternal {
		provisionCfg, err = essProvisionerConfig(cfg, identifier)
		if err != nil {
			return nil, err
		}
	}
	stackProvisioner, _, err := newStackProvisioner(cfg, provisionCfg)
	if err != nil {
		return nil, err
	}

	timestamp := cfg.IntegrationTest.TimestampEnabled

	extraEnv := map[string]string{}
	if cfg.IntegrationTest.AgentDevelop != "" {
		extraEnv["TEST_AGENT_DEVELOP"] = cfg.IntegrationTest.AgentDevelop
	}
	if cfg.IntegrationTest.CollectDiag != "" {
		extraEnv["AGENT_COLLECT_DIAG"] = cfg.IntegrationTest.CollectDiag
	}
	if cfg.IntegrationTest.KeepInstalled != "" {
		extraEnv["AGENT_KEEP_INSTALLED"] = cfg.IntegrationTest.KeepInstalled
	}

	extraEnv["TEST_LONG_RUNNING"] = cfg.IntegrationTest.LongRunning
	extraEnv["LONG_TEST_RUNTIME"] = cfg.IntegrationTest.LongTestRuntime
	extraEnv["TEST_UPGRADE_VERSIONS"] = cfg.IntegrationTest.UpgradeVersions

	// Control the gotestsum output format on the remote host. The remote test
	// process otherwise runs in quiet mode and prints nothing until a package
	// finishes. A host-set GOTESTSUM_FORMAT always wins; for the local provisioners
	// (multipass/kind/docker), where a human is watching, default to streaming each
	// test's progress live. CI (gcloud) is left untouched unless explicitly set.
	if format := os.Getenv("GOTESTSUM_FORMAT"); format != "" {
		extraEnv["GOTESTSUM_FORMAT"] = format
	} else if instanceProvisionerMode != gcloud.Name {
		extraEnv["GOTESTSUM_FORMAT"] = "standard-verbose"
	}

	repoDir := cfg.IntegrationTest.RepoPath
	if repoDir == "" {
		repoDir = "."
	}

	diagDir := filepath.Join("build", "diagnostics")
	_ = os.MkdirAll(diagDir, 0o755)

	runnerCfg := tcommon.Config{
		AgentVersion:   agentVersion,
		StackVersion:   agentStackVersion,
		BuildDir:       agentBuildDir,
		GOVersion:      goVersion,
		RepoDir:        repoDir,
		DiagnosticsDir: diagDir,
		StateDir:       ".integration-cache",
		Platforms:      testPlatforms(cfg),
		Packages:       testPackages(cfg),
		Groups:         testGroups(cfg),
		Matrix:         matrix,
		SingleTest:     singleTest,
		VerboseMode:    mg.Verbose(),
		Timestamp:      timestamp,
		TestFlags:      goTestFlags,
		ExtraEnv:       extraEnv,
	}

	r, err := runner.NewRunner(runnerCfg, instanceProvisioner, stackProvisioner, batches...)
	if err != nil {
		return nil, fmt.Errorf("failed to create runner: %w", err)
	}
	return r, nil
}

// essProvisionerConfig builds the ESS provisioner configuration (API key + region)
// used by both the stateful and serverless stack provisioners.
func essProvisionerConfig(cfg *devtools.Settings, identifier string) (ess.ProvisionerConfig, error) {
	essToken, ok, err := ess.GetESSAPIKey()
	if err != nil {
		return ess.ProvisionerConfig{}, err
	}
	if !ok {
		return ess.ProvisionerConfig{}, fmt.Errorf("ESS api key missing; run 'mage integration:auth'")
	}

	// Possible to change the region for deployment, default is gcp-us-west2 which is
	// the CFT region.
	essRegion := cfg.IntegrationTest.ESSRegion
	if essRegion == "" {
		essRegion = "gcp-us-west2"
	}

	return ess.ProvisionerConfig{
		Identifier: identifier,
		APIKey:     essToken,
		Region:     essRegion,
	}, nil
}

// newStackProvisioner creates the stack provisioner selected by STACK_PROVISIONER
// (defaulting to stateful), returning the provisioner and its resolved mode.
func newStackProvisioner(cfg *devtools.Settings, provisionCfg ess.ProvisionerConfig) (tcommon.StackProvisioner, string, error) {
	mode := cfg.IntegrationTest.StackProvisioner
	switch mode {
	case "", ess.ProvisionerStateful:
		mode = ess.ProvisionerStateful
		sp, err := ess.NewProvisioner(provisionCfg)
		return sp, mode, err
	case ess.ProvisionerServerless:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		sp, err := ess.NewServerlessProvisioner(ctx, provisionCfg)
		return sp, mode, err
	case ess.ProvisionerExternal:
		sp, err := ess.NewExternalProvisioner()
		return sp, mode, err
	case ess.ProvisionerLocal:
		sp, err := ess.NewLocalProvisioner()
		return sp, mode, err
	default:
		return nil, "", fmt.Errorf("STACK_PROVISIONER environment variable must be one of %q, %q, %q or %q, not %s",
			ess.ProvisionerStateful,
			ess.ProvisionerServerless,
			ess.ProvisionerExternal,
			ess.ProvisionerLocal,
			mode)
	}
}

func shouldBuildAgent(cfg *devtools.Settings) bool {
	return cfg.IntegrationTest.BuildAgent
}

func testPlatforms(cfg *devtools.Settings) []string {
	platformsStr := cfg.IntegrationTest.Platforms
	if platformsStr == "" {
		return nil
	}
	var platforms []string
	for _, p := range strings.Split(platformsStr, " ") {
		if p != "" {
			platforms = append(platforms, p)
		}
	}
	return platforms
}

func testPackages(cfg *devtools.Settings) []string {
	if cfg.IntegrationTest.Packages == "" {
		return nil
	}

	var packages []string
	for _, p := range strings.Split(cfg.IntegrationTest.Packages, ",") {
		if p == "tar.gz" {
			p = "targz"
		}
		packages = append(packages, p)
	}

	return packages
}

func testGroups(cfg *devtools.Settings) []string {
	groupsStr := cfg.IntegrationTest.Groups
	if groupsStr == "" {
		return nil
	}
	var groups []string
	for _, g := range strings.Split(groupsStr, " ") {
		if g != "" {
			groups = append(groups, g)
		}
	}
	return groups
}

// Pre-requisite: user must have the gcloud CLI installed
func authGCP(ctx context.Context, cfg *devtools.Settings) error {
	// We only need the service account token to exist.
	tokenPath, ok, err := getGCEServiceTokenPath(cfg)
	if err != nil {
		return err
	}
	if ok {
		// exists, so nothing to do
		return nil
	}

	// Use OS-appropriate command to find executables
	execFindCmd := "which"
	cliName := "gcloud"
	if runtime.GOOS == "windows" {
		execFindCmd = "where"
		cliName += ".exe"
	}

	// Check if gcloud CLI is installed
	cmd := exec.CommandContext(ctx, execFindCmd, cliName)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s CLI is not installed: %w", cliName, err)
	}

	// Check if user is already authenticated
	var authList []struct {
		Account string `json:"account"`
	}
	for authSuccess := false; !authSuccess; {
		cmd = exec.CommandContext(ctx, cliName, "auth", "list", "--filter=status:ACTIVE", "--format=json")
		output, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("unable to list authenticated accounts: %w", err)
		}

		if err := json.Unmarshal(output, &authList); err != nil {
			return fmt.Errorf("unable to parse authenticated accounts: %w", err)
		}

		if len(authList) > 0 {
			// We have at least one authenticated, active account. All set!
			authSuccess = true
			continue
		}

		fmt.Fprintln(os.Stderr, "❌  GCP authentication unsuccessful. Retrying...")

		// Try to authenticate user
		cmd = exec.CommandContext(ctx, cliName, "auth", "login")
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("unable to authenticate user: %w", err)
		}
	}

	// Use config for expected email domain and GCP project
	expectedEmailDomain := cfg.IntegrationTest.GCPEmailDomain
	if expectedEmailDomain == "" {
		expectedEmailDomain = "elastic.co"
	}
	expectedProject := cfg.IntegrationTest.GCPProject
	if expectedProject == "" {
		expectedProject = "elastic-platform-ingest"
	}

	// Check that authenticated account's email domain name
	email := authList[0].Account
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[1] != expectedEmailDomain {
		return fmt.Errorf("please authenticate with your @%s email address (currently authenticated with %s)", expectedEmailDomain, email)
	}

	// Check the authenticated account's project
	cmd = exec.CommandContext(ctx, cliName, "config", "get", "core/project")
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("unable to get project: %w", err)
	}
	project := strings.TrimSpace(string(output))
	if project != expectedProject {
		// Attempt to select correct GCP project
		fmt.Printf("Attempting to switch GCP project from [%s] to [%s]...\n", project, expectedProject)
		cmd = exec.CommandContext(ctx, cliName, "config", "set", "core/project", expectedProject)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("unable to switch project from [%s] to [%s]: %w", project, expectedProject, err)
		}
		project = expectedProject
	}

	// Check that the service account exists for the user
	var svcList []struct {
		Email string `json:"email"`
	}
	serviceAcctName := fmt.Sprintf("%s-agent-testing", strings.ReplaceAll(parts[0], ".", "-"))
	iamAcctName := fmt.Sprintf("%s@%s.iam.gserviceaccount.com", serviceAcctName, project)
	cmd = exec.CommandContext(ctx, cliName, "iam", "service-accounts", "list", "--format=json")
	output, err = cmd.Output()
	if err != nil {
		return fmt.Errorf("unable to list service accounts: %w", err)
	}
	if err := json.Unmarshal(output, &svcList); err != nil {
		return fmt.Errorf("unable to parse service accounts: %w", err)
	}
	found := false
	for _, svc := range svcList {
		if svc.Email == iamAcctName {
			found = true
			break
		}
	}
	if !found {
		cmd = exec.CommandContext(ctx, cliName, "iam", "service-accounts", "create", serviceAcctName)
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("unable to create service account %s: %w", serviceAcctName, err)
		}
	}

	// Check that the service account has the required roles
	cmd = exec.CommandContext(
		ctx, cliName, "projects", "get-iam-policy", project,
		"--flatten=bindings[].members",
		fmt.Sprintf("--filter=bindings.members:serviceAccount:%s", iamAcctName),
		"--format=value(bindings.role)")
	output, err = cmd.Output()
	if err != nil {
		return fmt.Errorf("unable to get roles for service account %s: %w", serviceAcctName, err)
	}
	roles := strings.Split(string(output), ";")
	missingRoles := gceFindMissingRoles(roles, []string{"roles/compute.admin", "roles/iam.serviceAccountUser"})
	for _, role := range missingRoles {
		cmd = exec.CommandContext(ctx, cliName, "projects", "add-iam-policy-binding", project,
			fmt.Sprintf("--member=serviceAccount:%s", iamAcctName),
			fmt.Sprintf("--role=%s", role))
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("failed to add role %s to service account %s: %w", role, serviceAcctName, err)
		}
	}

	// Create the key for the service account
	cmd = exec.CommandContext(ctx, cliName, "iam", "service-accounts", "keys", "create", tokenPath,
		fmt.Sprintf("--iam-account=%s", iamAcctName))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("failed to create key %s for service account %s: %w", tokenPath, serviceAcctName, err)
	}

	return nil
}

func gceFindMissingRoles(actual []string, expected []string) []string {
	var missing []string
	for _, e := range expected {
		if !slices.Contains(actual, e) {
			missing = append(missing, e)
		}
	}
	return missing
}

// localIdentifier returns a short identifier derived from the current OS user,
// used as the ESS stack name prefix when not using the gcloud provisioner.
func localIdentifier() string {
	if u := os.Getenv("USER"); u != "" {
		return fmt.Sprintf("at-%s", strings.ReplaceAll(u, ".", "-"))
	}
	if hostname, err := os.Hostname(); err == nil {
		return fmt.Sprintf("at-%s", strings.ReplaceAll(hostname, ".", "-"))
	}
	return "at-dev"
}

func getGCEServiceTokenPath(cfg *devtools.Settings) (string, bool, error) {
	serviceTokenPath := cfg.IntegrationTest.GCPServiceTokenFile
	if serviceTokenPath == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", false, fmt.Errorf("unable to determine user's home directory: %w", err)
		}
		serviceTokenPath = filepath.Join(homeDir, ".config", "gcloud", "agent-testing-service-token.json")
	}
	_, err := os.Stat(serviceTokenPath)
	if os.IsNotExist(err) {
		return serviceTokenPath, false, nil
	} else if err != nil {
		return serviceTokenPath, false, fmt.Errorf("unable to check for service account key file at %s: %w", serviceTokenPath, err)
	}
	return serviceTokenPath, true, nil
}

func authESS(ctx context.Context) error {
	essAPIKeyFile, err := ess.GetESSAPIKeyFilePath()
	if err != nil {
		return err
	}
	_, err = os.Stat(essAPIKeyFile)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(essAPIKeyFile), 0o700); err != nil {
			return fmt.Errorf("unable to create ESS config directory: %w", err)
		}

		if err := os.WriteFile(essAPIKeyFile, nil, 0o600); err != nil {
			return fmt.Errorf("unable to initialize ESS API key file: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("unable to check if ESS config directory exists: %w", err)
	}

	// Read API key from file
	data, err := os.ReadFile(essAPIKeyFile)
	if err != nil {
		return fmt.Errorf("unable to read ESS API key: %w", err)
	}

	essAPIKey := strings.TrimSpace(string(data))

	// Attempt to use API key to check if it's valid
	for authSuccess := false; !authSuccess; {
		client := ess.NewClient(ess.Config{ApiKey: essAPIKey})
		u, err := client.GetAccount(ctx, ess.GetAccountRequest{})
		if err != nil {
			return fmt.Errorf("unable to successfully connect to ESS API: %w", err)
		}

		if u.ID != "" {
			// We have a user. It indicates that the API key works. All set!
			authSuccess = true
			continue
		}

		fmt.Fprintln(os.Stderr, "❌  ESS authentication unsuccessful. Retrying...")

		prompt := fmt.Sprintf("Please provide a ESS API key for %s. To get your API key, "+
			"visit %s/account/keys:", client.BaseURL(), strings.TrimSuffix(client.BaseURL(), "/api/v1"))
		essAPIKey, err = stringPrompt(prompt)
		if err != nil {
			return fmt.Errorf("unable to read ESS API key from prompt: %w", err)
		}
	}

	// Write API key to file for future use
	if err := os.WriteFile(essAPIKeyFile, []byte(essAPIKey), 0o600); err != nil { //nolint:gosec // essAPIKeyFile comes from ess.GetESSAPIKeyFilePath(), not user input
		return fmt.Errorf("unable to persist ESS API key for future use: %w", err)
	}

	return nil
}

// stringPrompt asks for a string value using the label
func stringPrompt(prompt string) (string, error) {
	r := bufio.NewReader(os.Stdin)
	for {
		fmt.Fprint(os.Stdout, prompt+" ")
		s, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("unable to read answer: %w", err)
		}

		s = strings.TrimSpace(s)
		if s != "" {
			return s, nil
		}
	}
}

func writeFile(name string, data []byte, perm os.FileMode) error {
	err := os.WriteFile(name, data, perm)
	if err != nil {
		return fmt.Errorf("failed to write file %s: %w", name, err)
	}
	return nil
}

func hasSnapshotEnv(cfg *devtools.Settings) bool {
	return cfg.Build.Snapshot
}

func hasRunUntilFailure(cfg *devtools.Settings) bool {
	return cfg.IntegrationTest.RunUntilFailure
}

func hasCleanOnExit(cfg *devtools.Settings) bool {
	return cfg.IntegrationTest.CleanOnExit
}

// GolangCrossBuild builds the elastic-otel-collector binary in the golang-crossbuild container.
// Don't call directly; called from otel:crossBuild.
func (Otel) GolangCrossBuild(ctx context.Context) error {
	mg.Deps(EnsureCrossBuildOutputDir)

	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGolangCrossBuildArgs(cfg)
	params.Name = "elastic-otel-collector-" + cfg.Build.GOOS + "-" + cfg.Platform().Arch
	params.OutputDir = "build/golang-crossbuild"
	params.WorkDir = "internal/edot"
	params.Package = "."
	params.ExtraFlags = append(params.ExtraFlags, "-tags=agentbeat,"+grpcNoTraceTag)
	injectBuildVars(cfg, params.Vars)

	// Workaround for https://github.com/golang/go/issues/75077: the Go PE linker assigns
	// duplicate virtual addresses to DWARF sections in large binaries, causing Windows to
	// reject the executable. nodwarf5 avoids this. Only needed for dev builds since
	// production builds strip debug symbols via -s in DefaultGolangCrossBuildArgs.
	if cfg.Build.DevBuild && cfg.Build.GOOS == "windows" {
		if params.Env == nil {
			params.Env = map[string]string{}
		}
		params.Env["GOEXPERIMENT"] = "nodwarf5"
	}

	// embedded packetbeat is only included in a non-FIPS build
	if !cfg.Build.FIPSBuild {
		// requires the NPCAP installer on Windows
		// ending '/' is required or the installer will not be copied to the correct location
		if err := xpacketbeat.CopyNPCAPInstaller("beats/x-pack/packetbeat/npcap/installer/"); err != nil {
			// to allow local builds for Windows, this is allowed to fail
			fmt.Printf("WARNING: Running packetbeat on Windows will fail, as no npcap installer will be embedded\n")
			fmt.Printf("WARNING: Failed to copy npcap installer for Windows: %s\n", err)
		}

		// requires custom CGO_LDFLAGS and CGO_CFLAGS
		packetBeatArgs := packetbeat.GolangCrossBuildArgs()
		if params.Env == nil {
			params.Env = map[string]string{}
		}
		cgoLdflags, ok := packetBeatArgs.Env["CGO_LDFLAGS"]
		if ok {
			_, exists := params.Env["CGO_LDFLAGS"]
			if exists {
				return fmt.Errorf("CGO_LDFLAGS already exists and packetbeat CGO_LDFLAGS will overwrite")
			}
			params.Env["CGO_LDFLAGS"] = cgoLdflags
		}
		cgoCflags, ok := packetBeatArgs.Env["CGO_CFLAGS"]
		if ok {
			_, exists := params.Env["CGO_CFLAGS"]
			if exists {
				return fmt.Errorf("CGO_CFLAGS already exists and packetbeat CGO_CFLAGS will overwrite")
			}
			params.Env["CGO_CFLAGS"] = cgoCflags
		}
	}

	if err := devtools.GolangCrossBuild(ctx, cfg, params); err != nil {
		return err
	}

	return nil
}

// npcapImageSelector is similar to xpacketbeat.ImageSelector, using a single variable to enable it. Sadly
// xpacketbeat.ImageSelector cannot be used directly because it will use its own devtools that comes from the beats
// repository and will duplicate global state that is not correct for the elastic-agent.
func npcapImageSelector(windowsNpcap bool) devtools.ImageSelectorFunc {
	return func(cfg *devtools.Settings, platform string) (string, error) {
		image, err := devtools.CrossBuildImage(cfg, platform)
		if err != nil {
			return "", err
		}
		if !windowsNpcap {
			return image, nil
		}
		if strings.HasPrefix(platform, "windows/") {
			image = strings.ReplaceAll(image, "beats-dev", "observability-ci") // Temporarily work around naming of npcap image.
			switch platform {
			case "windows/amd64":
				image = strings.ReplaceAll(image, "main", "npcap-"+xpacketbeat.NpcapVersion)
			case "windows/arm64":
				image = strings.ReplaceAll(image, "windows-arm64", "npcap-arm64-"+xpacketbeat.NpcapVersion)
			}
		}
		return image, nil
	}
}

// CrossBuild builds the elastic-otel-collector binary in the golang-crossbuild container.
func (Otel) CrossBuild(ctx context.Context) error {
	mg.Deps(EnsureCrossBuildOutputDir)

	cfg := devtools.SettingsFromContext(ctx)

	opts := []devtools.CrossBuildOption{devtools.WithName("elastic-otel-collector"), devtools.WithTarget("otel:golangCrossBuild")}

	// embedded packetbeat is only included in a non-FIPS build
	if !cfg.Build.FIPSBuild {
		// download the NPCAP installer
		mg.SerialDeps(xpacketbeat.GetNpcapInstallerFn(filepath.Join("beats", "x-pack", "packetbeat")))
		// use the npcap build image for windows
		opts = append(opts, devtools.ImageSelector(npcapImageSelector(cfg.Docker.WindowsNpcap)))
	}

	return devtools.CrossBuild(ctx, cfg, opts...)
}

// GolangCrossBuildEDR builds the EDR flavor elastic-otel-collector binary inside the
// golang-crossbuild container. Do not use directly; use Otel.CrossBuildEDR instead.
// Built with the edr build tag, which removes beat subcommands and excludes
// heartbeat and packetbeat receivers.
func (Otel) GolangCrossBuildEDR(ctx context.Context) error {
	mg.Deps(EnsureCrossBuildOutputDir)

	cfg := devtools.SettingsFromContext(ctx)
	params := devtools.DefaultGolangCrossBuildArgs(cfg)
	params.Name = "elastic-otel-collector-edr-" + cfg.Build.GOOS + "-" + cfg.Platform().Arch
	params.OutputDir = "build/golang-crossbuild"
	params.WorkDir = "internal/edot"
	params.Package = "."
	params.ExtraFlags = append(params.ExtraFlags, "-tags=agentbeat,edr,"+grpcNoTraceTag)
	injectBuildVars(cfg, params.Vars)

	if cfg.Build.DevBuild && cfg.Build.GOOS == "windows" {
		if params.Env == nil {
			params.Env = map[string]string{}
		}
		params.Env["GOEXPERIMENT"] = "nodwarf5"
	}

	if err := devtools.GolangCrossBuild(ctx, cfg, params); err != nil {
		return err
	}

	return nil
}

// CrossBuildEDR builds the EDR flavor elastic-otel-collector binary for all target platforms.
// The resulting binary is named elastic-otel-collector-edr-<goos>-<arch> and compiled with the
// edr build tag, which removes beat subcommands and excludes heartbeat
// and packetbeat receivers.
func (Otel) CrossBuildEDR(ctx context.Context) error {
	mg.Deps(EnsureCrossBuildOutputDir)

	cfg := devtools.SettingsFromContext(ctx)

	opts := []devtools.CrossBuildOption{devtools.WithName("elastic-otel-collector-edr"), devtools.WithTarget("otel:golangCrossBuildEDR")}

	return devtools.CrossBuild(ctx, cfg, opts...)
}

func (Otel) Readme() error {
	fmt.Println(">> Building internal/edot/README.md")

	readmeTmpl := filepath.Join("internal", "edot", "templates", "README.md.tmpl")
	readmeOut := filepath.Join("internal", "edot", "README.md")

	// read README template
	tmpl, err := template.ParseFiles(readmeTmpl)
	if err != nil {
		return fmt.Errorf("failed to parse README template: %w", err)
	}

	data, err := otel.GetOtelDependencies(filepath.Join("internal", "edot", "go.mod"))
	if err != nil {
		return fmt.Errorf("failed to get OTel dependencies: %w", err)
	}

	// resolve template
	out, err := os.OpenFile(readmeOut, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", readmeOut, err)
	}
	defer out.Close()

	err = tmpl.Execute(out, data)
	if err != nil {
		return fmt.Errorf("failed to execute README template: %w", err)
	}

	// check that links are live
	mg.Deps(devtools.CheckLinksInFileAreLive(readmeOut))
	return nil
}

func (Otel) MetricbeatPrepareLightModules() error {
	return metricbeat.PrepareLightModulesPackaging(
		filepath.Join("beats", "x-pack", "metricbeat", "module"), // x-pack/metricbeat
		filepath.Join("beats", "metricbeat", "module"),           // metricbeat (oss)
	)
}

// StripOsquerydGolangCrossBuild runs inside of the cross-build container.
// Don't call directly; this is called from otel:osquerybeatFetchOsqueryDistros.
func (Otel) StripOsquerydGolangCrossBuild(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	for _, platform := range cfg.GetPlatforms() {
		if platform.GOOS() != os.Getenv("GOOS") || platform.Arch() != os.Getenv("GOARCH") {
			// only run on specific os/arch combination
			continue
		}

		switch platform.GOOS() {
		case "linux":
			var stripCmd string
			var binaryPath string
			switch platform.Arch() {
			case "amd64":
				stripCmd = "x86_64-linux-gnu-strip"
				binaryPath = "build/data/install/linux/amd64/osqueryd"
			case "arm64":
				stripCmd = "aarch64-linux-gnu-strip"
				binaryPath = "build/data/install/linux/arm64/osqueryd"
			default:
				return fmt.Errorf("unsupported linux architecture %s", platform.Arch())
			}
			if err := sh.RunV(stripCmd, binaryPath); err != nil {
				return fmt.Errorf("failed to strip osqueryd: %w", err)
			}

		case "darwin":
			var lipoArch string
			switch platform.Arch() {
			case "amd64":
				lipoArch = "x86_64"
			case "arm64":
				lipoArch = "arm64"
			default:
				return fmt.Errorf("unsupported darwin architecture %s", platform.Arch())
			}
			binaryPath := filepath.Join("build", "data", "install", "darwin", platform.Arch(),
				"osquery.app", "Contents", "MacOS", "osqueryd")
			if err := sh.RunV("lipo", "-thin", lipoArch, binaryPath, "-output", binaryPath); err != nil {
				return fmt.Errorf("failed to thin osqueryd for darwin/%s: %w", platform.Arch(), err)
			}
			if err := sh.RunV("llvm-strip", binaryPath); err != nil {
				return fmt.Errorf("failed to strip osqueryd for darwin/%s: %w", platform.Arch(), err)
			}

		default:
			return fmt.Errorf("unsupported OS %s for osqueryd stripping", platform.GOOS())
		}
	}

	return nil
}

func (Otel) OsquerybeatFetchOsqueryDistros(ctx context.Context) error {
	cfg := devtools.SettingsFromContext(ctx)
	mg.Deps(osquerybeat.FetchOsqueryDistros)

	// crossBuild container is used to strip the osqueryd binary (strip needs to be built for the specific
	// os/architecture for it to work properly)
	opts := []devtools.CrossBuildOption{devtools.WithName("strip-osqueryd"), devtools.WithTarget("otel:stripOsquerydGolangCrossBuild"), devtools.ForPlatforms("linux darwin")}
	return devtools.CrossBuild(ctx, cfg, opts...)
}

// PrepareBeats converts the beats submodule's .git file to a real .git directory.
// Git submodules by default have a .git file that points to the parent repo's .git/modules/<submodule> directory.
// When running  crossbuild in Docker, only the submodule directory is mounted, so the reference to the parent's
// .git/modules breaks. This function copies the actual git directory into the submodule so it works standalone
// in Docker. Call restoreBeatsSubmodule after the build to restore the original state.
func (Otel) PrepareBeats() error {
	beatsGitPath := filepath.Join("beats", ".git")

	// check if .git is a file (submodule) or directory (already converted)
	info, err := os.Lstat(beatsGitPath)
	if err != nil {
		return fmt.Errorf("failed to stat beats/.git: %w", err)
	}
	if info.IsDir() {
		// already a directory
		return nil
	}

	// read the .git file to get the gitdir path
	content, err := os.ReadFile(beatsGitPath)
	if err != nil {
		return fmt.Errorf("failed to read beats/.git file: %w", err)
	}
	gitdirLine := strings.TrimSpace(string(content))
	if !strings.HasPrefix(gitdirLine, "gitdir: ") {
		return fmt.Errorf("unexpected beats/.git content: %s", gitdirLine)
	}
	gitdirRelPath := strings.TrimPrefix(gitdirLine, "gitdir: ")

	// verify the source git directory exists
	gitdirAbsPath := filepath.Join("beats", gitdirRelPath)
	if _, err := os.Stat(gitdirAbsPath); err != nil { //nolint:gosec // gitdirRelPath comes from the local beats/.git submodule metadata, not user input
		return fmt.Errorf("git modules directory not found at %s: %w", gitdirAbsPath, err)
	}

	fmt.Printf(">> Converting beats submodule .git file to directory (source: %s)\n", gitdirAbsPath)

	// remove the .git file and copy the directory
	if err := os.Remove(beatsGitPath); err != nil {
		return fmt.Errorf("failed to remove beats/.git file: %w", err)
	}
	copyOpts := filecopy.Options{
		Skip: func(info os.FileInfo, src, dest string) (bool, error) {
			switch {
			case (info.Mode() & fs.ModeSocket) != 0:
				return true, nil
			default:
				return false, nil
			}
		},
	}
	if err := filecopy.Copy(gitdirAbsPath, beatsGitPath, copyOpts); err != nil {
		return fmt.Errorf("failed to copy git directory: %w", err)
	}

	// remove core.worktree from the copy (not the source) since the worktree path
	// is relative to the original .git/modules/beats location and is invalid in the copy.
	copyConfigPath := filepath.Join(beatsGitPath, "config")
	if err := sh.Run("git", "config", "-f", copyConfigPath, "--unset", "core.worktree"); err != nil {
		// exit code 5 means the key was not found, which is fine
		if sh.ExitStatus(err) != 5 {
			return fmt.Errorf("failed to unset core.worktree in copied git config: %w", err)
		}
	}

	// If the CI checkout used a pre-baked git mirror (BUILDKITE_GIT_MIRRORS_PATH /opt/git-mirrors),
	// git sets up the submodule with an alternates reference so objects are stored in the mirror,
	// not locally. The beats crossbuild mage target launches Docker mounting only the beats directory,
	// so the mirror path is not accessible inside the container and git commands fail with exit 128.
	// Repack all reachable objects into a local pack file and remove the alternates entry so the
	// copied .git directory is fully self-sufficient when mounted into Docker.
	alternatesPath := filepath.Join(beatsGitPath, "objects", "info", "alternates")
	if _, err := os.Stat(alternatesPath); err == nil {
		fmt.Println(">> Repacking beats git objects to remove git-mirror alternates dependency")
		if err := sh.Run("git", "-C", "beats", "repack", "-a", "-d"); err != nil {
			return fmt.Errorf("failed to repack beats git objects: %w", err)
		}
		if err := os.Remove(alternatesPath); err != nil {
			return fmt.Errorf("failed to remove beats git alternates file: %w", err)
		}
		fmt.Println(">> Beats git objects are now self-sufficient (alternates removed)")
	}

	fmt.Println(">> Successfully converted beats/.git to a directory")
	return nil
}

// restoreBeatsSubmodule restores the beats submodule's .git file after PrepareBeats converted it to a directory.
func restoreBeatsSubmodule() error {
	beatsGitPath := filepath.Join("beats", ".git")

	info, err := os.Lstat(beatsGitPath)
	if err != nil {
		if os.IsNotExist(err) {
			// already a file or doesn't exist, nothing to revert
			return nil
		}
		return fmt.Errorf("failed to stat %s: %w", beatsGitPath, err)
	}
	if !info.IsDir() {
		// already a file, nothing to revert
		return nil
	}

	// Point beats/.git back at the submodule's git directory, which PrepareBeats copied but left in place.
	// Don't let "git submodule update" recreate it: that also checks beats out at the commit recorded in
	// the parent repo, which differs from the working tree whenever the gitlink moved without a submodule
	// update (for example after CI merges a PR into its target branch). Switching the tree here breaks
	// builds that are compiling beats concurrently and throws away local beats changes.
	modulesPath, err := sh.Output("git", "rev-parse", "--git-path", "modules/beats")
	if err != nil {
		return fmt.Errorf("failed to find the beats submodule git directory: %w", err)
	}
	modulesAbsPath, err := filepath.Abs(modulesPath)
	if err != nil {
		return fmt.Errorf("failed to resolve %s: %w", modulesPath, err)
	}
	if _, err := os.Stat(modulesAbsPath); err != nil {
		return fmt.Errorf("beats submodule git directory not found at %s: %w", modulesAbsPath, err)
	}
	beatsAbsPath, err := filepath.Abs("beats")
	if err != nil {
		return fmt.Errorf("failed to resolve beats directory: %w", err)
	}
	gitdirRelPath, err := filepath.Rel(beatsAbsPath, modulesAbsPath)
	if err != nil {
		return fmt.Errorf("failed to compute beats gitdir path: %w", err)
	}

	// Remove the copied git directory
	if err := os.RemoveAll(beatsGitPath); err != nil {
		return fmt.Errorf("failed to remove beats/.git directory: %w", err)
	}
	gitFileContent := "gitdir: " + filepath.ToSlash(gitdirRelPath) + "\n"
	if err := os.WriteFile(beatsGitPath, []byte(gitFileContent), 0o644); err != nil {
		return fmt.Errorf("failed to write beats/.git file: %w", err)
	}

	fmt.Println(">> Reverted beats/.git to submodule reference")
	return nil
}

func (Otel) OsquerybeatCrossBuildExt(ctx context.Context) error {
	mg.Deps(Otel.PrepareBeats)
	defer func() {
		if err := restoreBeatsSubmodule(); err != nil {
			fmt.Printf("WARNING: failed to revert beats .git: %v\n", err)
		}
	}()
	fmt.Println("--- CrossBuild osquery-extension")
	osquerybeatDir := filepath.Join("beats", "x-pack", "osquerybeat")

	// The child mage process runs in the beats submodule, which has its own
	// magefile and its own default platform list. Without an explicit
	// PLATFORMS it would rebuild the osquery extension for every default
	// platform, not the host-only set our own magefile computed.
	cfg := devtools.SettingsFromContext(ctx)
	env := map[string]string{
		"PLATFORMS": strings.Join(cfg.GetPlatforms().Names(), " "),
	}
	if _, err := sh.Exec(env, os.Stdout, os.Stderr, "mage", "-d", osquerybeatDir, "crossBuildExt"); err != nil {
		return fmt.Errorf("failed to run mage -d %s crossBuildExt: %w", osquerybeatDir, err)
	}
	return nil
}

func (Otel) Prepare(ctx context.Context) {
	cfg := devtools.SettingsFromContext(ctx)
	deps := []interface{}{Otel.MetricbeatPrepareLightModules}
	if !cfg.Build.FIPSBuild {
		// fips build doesn't embed osquerybeat
		deps = append(deps, Otel.OsquerybeatFetchOsqueryDistros, Otel.OsquerybeatCrossBuildExt)
	}
	mg.Deps(deps...)
}

type Helm mg.Namespace

// RenderExamples runs the equivalent of `helm template` and `helm lint`
// for the examples of the Elastic Helm chart which are located at
// `deploy/helm/elastic-agent/examples` directory.
func (h Helm) RenderExamples() error {
	mg.SerialDeps(h.BuildDependencies)

	settings := cli.New() // Helm CLI settings
	actionConfig := &action.Configuration{}

	err := actionConfig.Init(settings.RESTClientGetter(), "default", "")
	if err != nil {
		return fmt.Errorf("failed to init helm action config: %w", err)
	}

	examplesPath := filepath.Join(helmChartPath, "examples")
	dirEntries, err := os.ReadDir(examplesPath)
	if err != nil {
		return fmt.Errorf("failed to read %s dir: %w", examplesPath, err)
	}

	for _, d := range dirEntries {
		if !d.IsDir() {
			continue
		}

		helmChart, err := loader.Load(helmChartPath)
		if err != nil {
			return fmt.Errorf("failed to load helm chart: %w", err)
		}

		exampleFullPath := filepath.Join(examplesPath, d.Name())

		helmValues := make(map[string]any)
		helmValuesFiles, err := filepath.Glob(filepath.Join(exampleFullPath, "*-values.yaml"))
		if err != nil {
			return fmt.Errorf("failed to get helm values files: %w", err)
		}

		for _, helmValuesFile := range helmValuesFiles {
			data, err := loadYamlFile(helmValuesFile)
			if err != nil {
				return fmt.Errorf("failed to load helm values file: %w", err)
			}
			maps.Copy(helmValues, data)
		}

		lintAction := action.NewLint()
		lintResult := lintAction.Run([]string{helmChartPath}, helmValues)
		if len(lintResult.Errors) > 0 {
			return fmt.Errorf("failed to lint helm chart for example %s: %w", exampleFullPath, errors.Join(lintResult.Errors...))
		}

		installAction := action.NewInstall(actionConfig)
		installAction.Namespace = "default"
		installAction.ReleaseName = "example"
		installAction.UseReleaseName = true
		installAction.DryRunStrategy = action.DryRunClient
		installAction.Replace = true
		installAction.KubeVersion = &helmchartcommon.KubeVersion{Version: "1.27.0"}
		relResult, err := installAction.Run(helmChart, helmValues)
		if err != nil {
			return fmt.Errorf("failed to install helm chart: %w", err)
		}
		rel, ok := relResult.(*releasev1.Release)
		if !ok {
			return fmt.Errorf("unexpected release type: %T", relResult)
		}

		renderedFolder := filepath.Join(exampleFullPath, "rendered")
		err = os.Mkdir(renderedFolder, 0o755)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("failed to create rendered directory: %w", err)
		}

		renderedManifestPath := filepath.Join(renderedFolder, "manifest.yaml")
		err = os.WriteFile(renderedManifestPath, []byte(rel.Manifest), 0o644)
		if err != nil {
			return fmt.Errorf("failed to write rendered manifest %q: %w", renderedManifestPath, err)
		}

		f, err := os.Open(renderedManifestPath)
		if err != nil {
			return fmt.Errorf("failed to open rendered manifest %q: %w", renderedManifestPath, err)
		}

		objs, err := kubernetes.LoadFromYAML(bufio.NewReader(f))
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("failed to load k8s objects from rendered manifest %q: %w", renderedManifestPath, err)
		}

		if len(objs) == 0 {
			return fmt.Errorf("rendered manifest %q is empty", renderedManifestPath)
		}
	}

	return nil
}

// UpdateAgentVersion updates the agent version in the Elastic-Agent and EDOT-Collector Helm charts.
func (Helm) UpdateAgentVersion() error {
	agentVersion := bversion.GetParsedAgentPackageVersion().CoreVersion()
	agentSnapshotVersion := agentVersion + "-SNAPSHOT"
	// until the Helm chart reaches GA this remains with -SNAPSHOT suffix
	// that's to differentiate it from the released charts in the Helm repo using
	// the same versioning scheme as the Unified Release process.
	agentChartVersion := agentVersion + "-SNAPSHOT"

	for yamlFile, keyVals := range map[string][]struct {
		key   string
		value string
	}{
		// values file for elastic-agent Helm Chart
		filepath.Join(helmChartPath, "values.yaml"): {
			{"agent.version", agentVersion},
			// always use the SNAPSHOT version for image tag
			// for the chart that resides in the git repo
			{"agent.image.tag", agentSnapshotVersion},
		},
		// Chart.yaml for elastic-agent Helm Chart
		filepath.Join(helmChartPath, "Chart.yaml"): {
			{"appVersion", agentVersion},
			{"version", agentChartVersion},
		},
		// edot-collector values file for kube-stack Helm Chart
		filepath.Join(helmOtelChartPath, "values.yaml"): {
			{"defaultCRConfig.image.tag", agentVersion},
		},
		filepath.Join(helmMOtelChartPath, "values.yaml"): {
			{"defaultCRConfig.image.tag", agentVersion},
		},
		filepath.Join(helmMOtelChartPath, "logs-values.yaml"): {
			{"defaultCRConfig.image.tag", agentVersion},
		},
	} {
		if err := updateYamlFile(yamlFile, keyVals...); err != nil {
			return fmt.Errorf("failed to update agent version: %w", err)
		}
	}

	return nil
}

// Lint lints the Elastic-Agent Helm chart.
func (h Helm) Lint() error {
	mg.SerialDeps(h.BuildDependencies)

	settings := cli.New() // Helm CLI settings
	actionConfig := &action.Configuration{}

	err := actionConfig.Init(settings.RESTClientGetter(), "default", "")
	if err != nil {
		return fmt.Errorf("failed to init helm action config: %w", err)
	}

	lintAction := action.NewLint()
	lintResult := lintAction.Run([]string{helmChartPath}, nil)
	if len(lintResult.Errors) > 0 {
		return fmt.Errorf("failed to lint helm chart: %w", errors.Join(lintResult.Errors...))
	}
	return nil
}

func updateYamlFile(path string, keyVal ...struct {
	key   string
	value string
},
) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	// Parse YAML into a Node structure because
	// it maintains comments
	var rootNode yaml.Node
	err = yaml.Unmarshal(data, &rootNode)
	if err != nil {
		return fmt.Errorf("failed to unmarshal YAML: %w", err)
	}

	if rootNode.Kind != yaml.DocumentNode {
		return fmt.Errorf("root node is not a document node")
	} else if len(rootNode.Content) == 0 {
		return fmt.Errorf("root node has no content")
	}

	for _, kv := range keyVal {
		if err := updateYamlNodes(rootNode.Content[0], kv.value, strings.Split(kv.key, ".")...); err != nil {
			return fmt.Errorf("failed to update agent version: %w", err)
		}
	}

	// Truncate values file
	file, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("failed to open file for writing: %w", err)
	}
	defer file.Close()

	// Create a YAML encoder with 2-space indentation
	encoder := yaml.NewEncoder(file)
	encoder.SetIndent(2)

	// Encode the updated YAML node back to the file
	err = encoder.Encode(&rootNode)
	if err != nil {
		return fmt.Errorf("failed to encode updated YAML: %w", err)
	}
	return nil
}

func (Helm) ensureRepository(repoName, repoURL string, settings *cli.EnvSettings) error {
	repoFile := settings.RepositoryConfig
	// Load existing repositories
	file, err := repo.LoadFile(repoFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			file = repo.NewFile()
		} else {
			return fmt.Errorf("could not load Helm repository config: %w", err)
		}
	}

	// Check if the repository is already added
	for _, entry := range file.Repositories {
		if entry.URL == repoURL {
			// repository already exists
			return nil
		}
	}

	// Add the repository
	entry := &repo.Entry{
		Name: repoName,
		URL:  repoURL,
	}

	chartRepo, err := repo.NewChartRepository(entry, getter.All(settings))
	if err != nil {
		return fmt.Errorf("could not create repo %s: %w", repoURL, err)
	}

	err = devtools.Retry(func() error {
		_, err := chartRepo.DownloadIndexFile()
		return err
	})
	if err != nil {
		return fmt.Errorf("could not download index file for repo %s: %w", repoURL, err)
	}

	file.Update(entry)
	if err := file.WriteFile(repoFile, 0o644); err != nil {
		return fmt.Errorf("could not write Helm repository config: %w", err)
	}

	return nil
}

func (h Helm) handleDependencies(update bool) error {
	settings := cli.New()
	settings.SetNamespace("")
	actionConfig := &action.Configuration{}

	chartFilePath := filepath.Join(helmChartPath, "Chart.yaml")
	chartFile, err := os.ReadFile(chartFilePath)
	if err != nil {
		return fmt.Errorf("could not read %q: %w", chartFilePath, err)
	}

	dependencies := struct {
		Entry []struct {
			Name       string `yaml:"name"`
			Repository string `yaml:"repository"`
		} `yaml:"dependencies"`
	}{}

	if err := os.RemoveAll(filepath.Join(helmChartPath, "charts")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not remove %s/charts: %w", helmChartPath, err)
	}

	err = yaml.Unmarshal(chartFile, &dependencies)
	if err != nil {
		return fmt.Errorf("could not unmarshal %s/Chart.yaml: %w", helmChartPath, err)
	}

	for _, dep := range dependencies.Entry {
		err := h.ensureRepository(dep.Name, dep.Repository, settings)
		if err != nil {
			return err
		}
	}

	err = actionConfig.Init(settings.RESTClientGetter(), settings.Namespace(), "")
	if err != nil {
		return fmt.Errorf("failed to init helm action config: %w", err)
	}

	client := action.NewDependency()

	registryClient, err := registry.NewClient(
		registry.ClientOptDebug(settings.Debug),
		registry.ClientOptEnableCache(true),
		registry.ClientOptWriter(os.Stderr),
		registry.ClientOptCredentialsFile(settings.RegistryConfig),
	)
	if err != nil {
		return fmt.Errorf("failed to create helm registry client: %w", err)
	}

	buffer := bytes.Buffer{}

	man := &downloader.Manager{
		Out:              bufio.NewWriter(&buffer),
		ChartPath:        helmChartPath,
		Keyring:          client.Keyring,
		SkipUpdate:       true,
		Getters:          getter.All(settings),
		RegistryClient:   registryClient,
		RepositoryConfig: settings.RepositoryConfig,
		RepositoryCache:  settings.RepositoryCache,
		ContentCache:     settings.ContentCache,
		Debug:            settings.Debug,
	}
	if client.Verify {
		man.Verify = downloader.VerifyIfPossible
	}

	if update {
		if err = devtools.Retry(man.Update); err != nil {
			return fmt.Errorf("failed to update helm dependencies: %w", err)
		}
	} else {
		if err = devtools.Retry(man.Build); err != nil {
			return fmt.Errorf("failed to build helm dependencies: %w", err)
		}
	}

	subChartDir := filepath.Join(helmChartPath, "charts")

	subChartArchives, err := filepath.Glob(filepath.Join(subChartDir, "*.tgz"))
	if err != nil {
		return fmt.Errorf("failed to get subchart archives: %w", err)
	}

	if len(subChartArchives) != len(dependencies.Entry) {
		return fmt.Errorf("expected %d subchart archives, got %d", len(dependencies.Entry), len(subChartArchives))
	}

	for _, subChartArchive := range subChartArchives {
		err := devtools.Extract(subChartArchive, subChartDir)
		if err != nil {
			return fmt.Errorf("failed to extract %q: %w", subChartArchive, err)
		}

		err = os.Remove(subChartArchive)
		if err != nil {
			return fmt.Errorf("failed to remove %q: %w", subChartArchive, err)
		}
	}

	return nil
}

// BuildDependencies builds the dependencies for the Elastic-Agent Helm chart.
//
// This is a custom implementation that extends the functionality of `helm dependency update`.
// The standard Helm command assumes that all dependency repositories have been added beforehand
// via `helm repo add`, otherwise it fails. This method improves usability by ensuring all
// required repositories are added automatically before resolving dependencies.
//
// Furthermore, `helm dependency update` downloads dependencies as `.tgz` archives into the `charts/`
// directory but does not untar them. For our integration tests, we require the subcharts to be
// extracted. This method downloads and extracts each `.tgz` archive and removes the archive afterward,
// so that only the extracted subcharts remain in the `charts/` directory.
func (h Helm) BuildDependencies() error {
	return h.handleDependencies(false)
}

func (h Helm) UpdateDependencies() error {
	return h.handleDependencies(true)
}

// Package packages the Elastic-Agent Helm chart. Note that you need to set SNAPSHOT="false" to build a production-ready package.
func (h Helm) Package(ctx context.Context) error {
	fmt.Println("--- Package Helm chart distribution")
	mg.SerialDeps(h.BuildDependencies)

	cfg := devtools.SettingsFromContext(ctx)

	// Use package-version overrides so the Helm chart version matches the
	// other snapshot artifacts built in the same DRA run. Use
	// USE_PACKAGE_VERSION=false to disable this (e.g. during a GHA-triggered
	// Helm chart release, where the chart version comes from the release tag).
	cfg, err := cfg.WithPackageVersionOverrides()
	if err != nil {
		return fmt.Errorf("failed applying %s overrides: %w", devtools.PackageVersionFilename, err)
	}

	cfg, err = cfg.WithManifestInfo(ctx)
	if err != nil {
		return fmt.Errorf("failed downloading manifest: %w", err)
	}
	agentPackageVersion := cfg.AgentPackageVersion()
	agentImageTag := agentPackageVersion + devtools.MaybeSnapshotSuffix(cfg)
	agentChartVersion := agentPackageVersion + devtools.MaybeSnapshotSuffix(cfg)

	for yamlFile, keyVals := range map[string][]struct {
		key   string
		value string
	}{
		// values file for elastic-agent Helm Chart
		filepath.Join(helmChartPath, "values.yaml"): {
			{"agent.version", agentPackageVersion},
			// always use the SNAPSHOT version for image tag
			// for the chart that resides in the git repo
			{"agent.image.tag", agentImageTag},
		},
		// Chart.yaml for elastic-agent Helm Chart
		filepath.Join(helmChartPath, "Chart.yaml"): {
			{"appVersion", agentPackageVersion},
			{"version", agentChartVersion},
		},
	} {
		if err := updateYamlFile(yamlFile, keyVals...); err != nil {
			return fmt.Errorf("failed to update agent version: %w", err)
		}
	}

	// lint before packaging
	if err := h.Lint(); err != nil {
		return err
	}

	settings := cli.New() // Helm CLI settings
	actionConfig := &action.Configuration{}

	err = actionConfig.Init(settings.RESTClientGetter(), "default", "")
	if err != nil {
		return fmt.Errorf("failed to init helm action config: %w", err)
	}

	packageAction := action.NewPackage()
	packagePath, err := packageAction.Run(helmChartPath, nil)
	if err != nil {
		return fmt.Errorf("failed to package helm chart: %w", err)
	}

	// Create a copy with the DRA naming convention
	// TODO: as soon as we confirm DRA works as expected we will replace the original naming
	alternativeName := fmt.Sprintf("elastic-agent-helm-chart-%s.tgz", agentChartVersion)

	srcFile := packagePath
	dstFile := filepath.Join(devtools.DistributionsDir, alternativeName)

	fmt.Printf(">>> CopyFile from %s to %s\n", srcFile, dstFile)
	devtools.CreateDir(dstFile)
	if err := copyFile(srcFile, dstFile); err != nil {
		return fmt.Errorf("failed to create alternative package name: %w", err)
	}

	return nil
}

func updateYamlNodes(rootNode *yaml.Node, value string, keys ...string) error {
	if len(keys) == 0 {
		return fmt.Errorf("no keys provided")
	}

	for i := 0; i < len(rootNode.Content)-1; i += 2 {
		agentKey := rootNode.Content[i]
		agentValue := rootNode.Content[i+1]

		if agentKey.Value == keys[0] {
			if len(keys) == 1 {
				agentValue.Value = value
				return nil
			}

			return updateYamlNodes(agentValue, value, keys[1:]...)
		}
	}

	return fmt.Errorf("key %s not found", keys[0])
}

func loadYamlFile(path string) (map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	decoder := yaml.NewDecoder(f)
	var data map[string]any
	if err := decoder.Decode(&data); err != nil {
		return nil, err
	}
	return data, nil
}

func getMacOSMajorVersion() (int, error) {
	ver, err := sh.Output("sw_vers", "-productVersion")
	if err != nil {
		return 0, err
	}

	majorVerStr := strings.Split(ver, ".")[0]
	majorVer, err := strconv.Atoi(majorVerStr)
	if err != nil {
		return 0, fmt.Errorf("unable to parse major version from %q: %w", ver, err)
	}

	return majorVer, nil
}

// loadReleaseConfig loads mage Settings and requires NEXT_RELEASE for workflows.
func loadReleaseConfig() (*release.ReleaseConfig, error) {
	settings, err := devtools.LoadSettings()
	if err != nil {
		return nil, err
	}
	if err := settings.RequireRelease(); err != nil {
		return nil, err
	}
	cfg := settings.Release
	return &cfg, nil
}

// UpdateVersion updates the version in version/version.go
func (Release) UpdateVersion(version string) error {
	return release.UpdateVersion(version)
}

// UpdateDocs updates version references in documentation and K8s manifests
func (Release) UpdateDocs(version string) error {
	return release.UpdateDocs(version)
}

// UpdatePatchDocs updates :stack-version: in version/docs/version.asciidoc
func (Release) UpdatePatchDocs(version string) error {
	return release.UpdatePatchDocs(version)
}

// UpdateMergify adds a new backport rule to .mergify.yml
func (Release) UpdateMergify(version string) error {
	return release.UpdateMergify(version)
}

// RunMajorMinor orchestrates the complete major/minor release workflow
// Set DRY_RUN=true to preview changes without pushing
func (Release) RunMajorMinor() error {
	cfg, err := loadReleaseConfig()
	if err != nil {
		return err
	}
	return release.RunMajorMinorRelease(cfg)
}

// RunPatch orchestrates the complete patch release workflow
// Set DRY_RUN=true to preview changes without pushing
func (Release) RunPatch() error {
	cfg, err := loadReleaseConfig()
	if err != nil {
		return err
	}
	return release.RunPatchRelease(cfg)
}

// EnsureIssueTracker creates or updates the Elastic Agent release checklist issue for
// NEXT_RELEASE, linking related Elastic Agent PRs labeled "release".
func (Release) EnsureIssueTracker() error {
	cfg, err := loadReleaseConfig()
	if err != nil {
		return err
	}
	return release.EnsureReleaseIssueTracker(cfg, nil)
}
