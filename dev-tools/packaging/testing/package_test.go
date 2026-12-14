// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package testing

// This file contains tests that can be run on the generated packages.
// To run these tests use `go test package_test.go`.

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/blakesmith/ar"
	"github.com/cavaliergopher/rpm"
	"github.com/docker/go-units"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/dev-tools/mage"
	"github.com/elastic/elastic-agent/dev-tools/notice"
	v1 "github.com/elastic/elastic-agent/pkg/api/v1"
)

const (
	expectedConfigMode     = os.FileMode(0600)
	expectedManifestMode   = os.FileMode(0644)
	expectedModuleFileMode = expectedManifestMode
	expectedModuleDirMode  = os.FileMode(0755)

	rootUser = "root"
)

var (
	excludedPathsPattern        = regexp.MustCompile(`node_modules`)
	configFilePattern           = regexp.MustCompile(`.*beat\.spec.yml$|.*beat\.yml$|apm-server\.yml|elastic-agent\.yml$$`)
	otelcolScriptPattern        = regexp.MustCompile(`/otelcol$`)
	manifestFilePattern         = regexp.MustCompile(`manifest.yml`)
	modulesDirPattern           = regexp.MustCompile(`module/.+`)
	modulesDDirPattern          = regexp.MustCompile(`modules.d/$`)
	modulesDFilePattern         = regexp.MustCompile(`modules.d/.+`)
	monitorsDFilePattern        = regexp.MustCompile(`monitors.d/.+`)
	systemdUnitFilePattern      = regexp.MustCompile(`/lib/systemd/system/.*\.service`)
	hintsInputsDFilePattern     = regexp.MustCompile(`usr/share/elastic-agent/hints.inputs.d/.*\.yml`)
	otelSamplesFilePattern      = regexp.MustCompile(`otel_samples/.+[^/]$`)
	otelCollectorSpecPattern    = regexp.MustCompile(`elastic-otel-collector\.spec\.yml$`)
	endpointResourcesZipPattern = regexp.MustCompile(`endpoint-security-resources\.zip$`)
	cloudDefendPattern          = regexp.MustCompile(`/cloud-defend(\.spec\.yml)?$`)
	componentYmlPattern         = regexp.MustCompile(`usr/share/elastic-agent/data/elastic-agent-[^/]+/components/.+\.yml$`)
	otelCollectorBinaryPattern  = regexp.MustCompile(`usr/share/elastic-agent/data/elastic-agent-[^/]+/components/elastic-otel-collector$`)

	licenseFiles = []string{"LICENSE.txt", "NOTICE.txt"}
)

var (
	files             = flag.String("files", "../build/distributions/*", "filepath glob containing package files")
	sourceRoot        = flag.String("source-root", "../", "path to root directory of Agent repository")
	modules           = flag.Bool("modules", false, "check modules folder contents")
	minModules        = flag.Int("min-modules", 4, "minimum number of modules to expect in modules folder")
	modulesd          = flag.Bool("modules.d", false, "check modules.d folder contents")
	monitorsd         = flag.Bool("monitors.d", false, "check monitors.d folder contents")
	rootOwner         = flag.Bool("root-owner", false, "expect root to own package files")
	rootUserContainer = flag.Bool("root-user-container", false, "expect root in container user")
)

func TestRPM(t *testing.T) {
	rpms := getFiles(t, regexp.MustCompile(`\.rpm$`))
	for _, rpm := range rpms {
		t.Run(filepath.Base(rpm), func(t *testing.T) {
			checkRPM(t, rpm)
		})
	}
}

func TestDeb(t *testing.T) {
	debs := getFiles(t, regexp.MustCompile(`\.deb$`))
	buf := new(bytes.Buffer)
	for _, deb := range debs {
		t.Run(filepath.Base(deb), func(t *testing.T) {
			checkDeb(t, deb, buf)
		})
	}
}

func TestTar(t *testing.T) {
	// Regexp matches *-arch.tar.gz, but not *-arch.docker.tar.gz
	tarFiles := getFiles(t, regexp.MustCompile(`-\w+\.tar\.gz$`))
	for _, tarFile := range tarFiles {
		t.Run(filepath.Base(tarFile), func(t *testing.T) {
			if strings.Contains(tarFile, "-core-") {
				t.Skip("core package is not checked")
			}
			fipsPackage := strings.Contains(tarFile, "-fips-")
			checkTar(t, tarFile, fipsPackage)
		})
	}
}

func TestZip(t *testing.T) {
	zips := getFiles(t, regexp.MustCompile(`^\w+\S+.zip$`))
	for _, zip := range zips {
		t.Run(filepath.Base(zip), func(t *testing.T) {
			if strings.Contains(zip, "-core-") {
				t.Skip("core package is not checked")
			}
			checkZip(t, zip)
		})
	}
}

func TestDocker(t *testing.T) {
	dockers := getFiles(t, regexp.MustCompile(`\.docker\.tar\.gz$`))
	sizeMap := make(map[string]int64)
	for _, docker := range dockers {
		fipsPackage := strings.Contains(docker, "-fips-")
		t.Run(filepath.Base(docker), func(t *testing.T) {
			t.Log(docker)
			k, s := checkDocker(t, docker, fipsPackage)
			sizeMap[k] = s
		})
	}

	if len(dockers) == 0 {
		return
	}

	// NOTE: "elastic-otel-collector" and "elastic-otel-collector-wolfi" variants used to be part of the
	// following size comparisons test. However, by including them we cannot guarantee the order as
	// they exclude some agent components but include additional external dependencies that makes them
	// diverge from the other variants.
	// As a result, the size comparison becomes non-deterministic.

	// expected variants size order ascending
	for _, variantsExpectedSizeOrder := range [][]string{
		{"elastic-agent-slim", "elastic-agent"},
		{"elastic-agent-slim-wolfi", "elastic-agent-wolfi"},
	} {
		var builtVariantsExpectedOrder []string
		builtVariantSizes := make(map[string]int64)

		// extract the built variants based on expected size order
		for _, variant := range variantsExpectedSizeOrder {
			if size, ok := sizeMap[variant]; ok {
				builtVariantsExpectedOrder = append(builtVariantsExpectedOrder, variant)
				builtVariantSizes[variant] = size
			}
		}

		if len(builtVariantSizes) == 0 {
			// no built variants found
			continue
		}

		// sort the built variants by size
		variantOrderBySize := slices.Clone(builtVariantsExpectedOrder)
		sort.SliceStable(variantOrderBySize, func(i, j int) bool {
			return builtVariantSizes[variantOrderBySize[i]] < builtVariantSizes[variantOrderBySize[j]]
		})

		// ensure the built variants are in the expected size order
		assert.Equal(t, builtVariantsExpectedOrder, variantOrderBySize, "unexpected variant size ordering")
	}
}

// Sub-tests

func checkRPM(t *testing.T, file string) {
	p, _, err := readRPM(file)
	if err != nil {
		t.Error(err)
		return
	}

	checkConfigPermissions(t, p)
	checkConfigOwner(t, p, *rootOwner)
	checkManifestPermissions(t, p)
	checkManifestOwner(t, p, *rootOwner)
	checkModulesOwner(t, p, *rootOwner)
	checkModulesPermissions(t, p)
	checkModulesPresent(t, "/usr/share", p)
	checkModulesDPresent(t, "/etc/", p)
	checkMonitorsDPresent(t, "/etc", p)
	checkLicensesPresent(t, "/usr/share", p)
	checkSystemdUnitPermissions(t, p)
	checkFilePermissions(t, p, otelSamplesFilePattern, expectedManifestMode)
	checkFilePermissions(t, p, otelCollectorSpecPattern, expectedManifestMode)
	checkFilePermissions(t, p, endpointResourcesZipPattern, expectedManifestMode)
	ensureNoBuildIDLinks(t, p)
}

func checkDeb(t *testing.T, file string, buf *bytes.Buffer) {
	p, err := readDeb(file, buf)
	if err != nil {
		t.Error(err)
		return
	}

	// deb file permissions are managed post-install
	checkConfigPermissions(t, p)
	checkConfigOwner(t, p, true)
	checkManifestPermissions(t, p)
	checkManifestOwner(t, p, true)
	checkModulesPresent(t, "./usr/share", p)
	checkModulesDPresent(t, "./etc/", p)
	checkMonitorsDPresent(t, "./etc/", p)
	checkLicensesPresent(t, "./usr/share", p)
	checkModulesOwner(t, p, true)
	checkModulesPermissions(t, p)
	checkSystemdUnitPermissions(t, p)
	checkFilePermissions(t, p, otelSamplesFilePattern, expectedManifestMode)
	checkFilePermissions(t, p, otelCollectorSpecPattern, expectedManifestMode)
	checkFilePermissions(t, p, endpointResourcesZipPattern, expectedManifestMode)
}

func checkTar(t *testing.T, file string, fipsCheck bool) {
	p, err := readTar(file)
	if err != nil {
		t.Error(err)
		return
	}

	checkConfigPermissions(t, p)
	checkConfigOwner(t, p, true)
	checkManifestPermissions(t, p)
	checkModulesPresent(t, "", p)
	checkModulesDPresent(t, "", p)
	checkModulesPermissions(t, p)
	checkModulesOwner(t, p, true)
	checkFilePermissions(t, p, otelSamplesFilePattern, expectedManifestMode)
	checkFilePermissions(t, p, otelCollectorSpecPattern, expectedManifestMode)
	checkFilePermissions(t, p, endpointResourcesZipPattern, expectedManifestMode)
	checkLicensesPresent(t, "", p)
	checkCloudDefendNotPresent(t, p)

	// extract archive in a temporary directory
	tempExtractionPath := t.TempDir()
	err = mage.Extract(file, tempExtractionPath)
	require.NoErrorf(t, err, "error extracting archive %q", file)

	t.Run("check_manifest_file", testManifestFile(tempExtractionPath, fipsCheck))
	t.Run("check_notice_file", testNoticeFile(tempExtractionPath, fipsCheck))

	checkSha512PackageHash(t, file)

	if fipsCheck {
		t.Run("FIPS check", func(t *testing.T) {
			checkFIPS(t, tempExtractionPath)
		})
	}
}

func checkZip(t *testing.T, file string) {
	p, err := readZip(t, file, checkNpcapNotices)
	if err != nil {
		t.Error(err)
		return
	}

	checkConfigPermissions(t, p)
	checkManifestPermissions(t, p)
	checkModulesPresent(t, "", p)
	checkModulesDPresent(t, "", p)
	checkModulesPermissions(t, p)
	checkFilePermissions(t, p, otelSamplesFilePattern, expectedManifestMode)
	checkFilePermissions(t, p, otelCollectorSpecPattern, expectedManifestMode)
	checkFilePermissions(t, p, endpointResourcesZipPattern, expectedManifestMode)
	checkLicensesPresent(t, "", p)

	// extract archive in a temporary directory
	tempExtractionPath := t.TempDir()
	err = mage.Extract(file, tempExtractionPath)
	require.NoErrorf(t, err, "error extracting archive %q", file)

	t.Run("check_manifest_file", testManifestFile(tempExtractionPath, false))
	t.Run("check_notice_file", testNoticeFile(tempExtractionPath, false))

	checkSha512PackageHash(t, file)
}

func testManifestFile(agentPackageRootDir string, checkFips bool) func(t *testing.T) {
	return func(t *testing.T) {
		checkManifestFileContents(t, getExtractedPackageDir(agentPackageRootDir, t))
	}
}

func testNoticeFile(agentPackageRootDir string, checkFips bool) func(t *testing.T) {
	return func(t *testing.T) {
		checkNoticeFileContents(t, getExtractedPackageDir(agentPackageRootDir, t), checkFips)
	}
}

func getExtractedPackageDir(agentPackageRootDir string, t *testing.T) string {
	dirEntries, err := os.ReadDir(agentPackageRootDir)
	require.NoErrorf(t, err, "error listing extraction dir %q", agentPackageRootDir)
	require.Lenf(t, dirEntries, 1, "archive should contain a single directory: found %v", dirEntries)

	return filepath.Join(agentPackageRootDir, dirEntries[0].Name())
}

func checkManifestFileContents(t *testing.T, extractedPackageDir string) {
	t.Log("Checking file manifest.yaml")
	m := parseManifest(t, extractedPackageDir)

	assert.Equal(t, v1.ManifestKind, m.Kind, "manifest specifies wrong kind")
	assert.Equal(t, v1.VERSION, m.Version, "manifest specifies wrong api version")

	assert.NotEmpty(t, m.Package.Version, "manifest version must not be empty")
	assert.NotEmpty(t, m.Package.Hash, "manifest hash must not be empty")

	if assert.NotEmpty(t, m.Package.PathMappings, "path mappings in manifest are empty") {
		versionedHome := m.Package.VersionedHome
		assert.DirExistsf(t, filepath.Join(extractedPackageDir, versionedHome), "versionedHome directory %q not found in %q", versionedHome, extractedPackageDir)
		if assert.Contains(t, m.Package.PathMappings[0], versionedHome, "path mappings in manifest do not contain the extraction path for versionedHome") {
			// the first map should have the mapping for the data/elastic-agent-****** path)
			mappedPath := m.Package.PathMappings[0][versionedHome]
			assert.Contains(t, mappedPath, m.Package.Version, "mapped path for versionedHome does not contain the package version")
			if m.Package.Snapshot {
				assert.Contains(t, mappedPath, "SNAPSHOT", "mapped path for versionedHome does not contain the snapshot qualifier")
			}
		}
	}
}

func parseManifest(t *testing.T, dir string) v1.PackageManifest {
	manifestReadCloser, err := os.Open(filepath.Join(dir, v1.ManifestFileName))
	if err != nil {
		t.Fatalf("opening manifest %s : %v", v1.ManifestFileName, err)
	}
	defer func(closer io.ReadCloser) {
		err := closer.Close()
		assert.NoError(t, err, "error closing manifest file")
	}(manifestReadCloser)

	m, err := v1.ParseManifest(manifestReadCloser)
	if err != nil {
		t.Fatalf("unmarshaling package manifest: %v", err)
	}
	return *m
}

func checkNoticeFileContents(t *testing.T, extractedPackageDir string, checkFips bool) {
	t.Logf("Checking package file NOTICE.txt; checkFips = %t", checkFips)

	// Hash the source NOTICE file
	sourceNoticeFile := filepath.Join(*sourceRoot, notice.NoticeFilename)
	if checkFips {
		sourceNoticeFile = filepath.Join(*sourceRoot, notice.FIPSNoticeFilename)
	}
	sourceNoticeFile, err := filepath.Abs(sourceNoticeFile)
	require.NoError(t, err)

	sourceNoticeFileHash, err := fileHash(sourceNoticeFile)
	require.NoError(t, err)

	// Hash the NOTICE file in the package
	packageNoticeFile := filepath.Join(extractedPackageDir, "NOTICE.txt")
	packageNoticeFileHash, err := fileHash(packageNoticeFile)
	require.NoError(t, err)

	// Compare the two hashes; they should be equal
	require.Equalf(
		t, sourceNoticeFileHash, packageNoticeFileHash,
		"Contents of NOTICE.txt file in package are not the same as contents of %s", sourceNoticeFile,
	)
}

func fileHash(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}

	return h.Sum(nil), nil
}

const (
	npcapLicense    = `Dependency : Npcap \(https://nmap.org/npcap/\)`
	libpcapLicense  = `Dependency : Libpcap \(http://www.tcpdump.org/\)`
	winpcapLicense  = `Dependency : Winpcap \(https://www.winpcap.org/\)`
	radiotapLicense = `Dependency : ieee80211_radiotap.h Header File`
)

// This reflects the order that the licenses and notices appear in the relevant files.
var npcapLicensePattern = regexp.MustCompile(
	"(?s)" + npcapLicense +
		".*" + libpcapLicense +
		".*" + winpcapLicense +
		".*" + radiotapLicense,
)

func checkNpcapNotices(pkg, file string, contents io.Reader) error {
	if !strings.Contains(pkg, "packetbeat") {
		return nil
	}

	wantNotices := strings.Contains(pkg, "windows") && !strings.Contains(pkg, "oss")

	// If the packetbeat README.md is made to be generated
	// conditionally then it should also be checked here.
	pkg = filepath.Base(pkg)
	file, err := filepath.Rel(pkg[:len(pkg)-len(filepath.Ext(pkg))], file)
	if err != nil {
		return err
	}
	switch file {
	case "NOTICE.txt":
		if npcapLicensePattern.MatchReader(bufio.NewReader(contents)) != wantNotices {
			if wantNotices {
				return fmt.Errorf("Npcap license section not found in %s file in %s", file, pkg)
			}
			return fmt.Errorf("unexpected Npcap license section found in %s file in %s", file, pkg)
		}
	}
	return nil
}

func checkDocker(t *testing.T, file string, fipsPackage bool) (string, int64) {
	if strings.Contains(file, "elastic-otel-collector") {
		return checkEdotCollectorDocker(t, file)
	}

	if strings.Contains(file, "-ironbank-") {
		return checkIronbankDocker(t, file)
	}

	p, info, err := readDocker(t, file, true)
	if err != nil {
		t.Errorf("error reading file %v: %v", file, err)
		return "", -1
	}

	checkDockerEntryPoint(t, p, info)
	checkDockerLabels(t, p, info, file)
	checkDockerUser(t, p, info, *rootUserContainer)
	checkRequiredFilePermissions(t, p, configFilePattern, os.FileMode(0644))
	if !fipsPackage {
		// FIPS docker image do not contain an otelcol script, run this check only on non FIPS-capable images
		checkRequiredFilePermissions(t, p, otelcolScriptPattern, os.FileMode(0755))
	}
	checkManifestPermissionsWithMode(t, p, os.FileMode(0644))
	checkFilePermissions(t, p, otelSamplesFilePattern, expectedManifestMode)
	checkFilePermissions(t, p, otelCollectorSpecPattern, expectedManifestMode)
	checkFilePermissions(t, p, endpointResourcesZipPattern, expectedManifestMode)
	checkModulesPresent(t, "", p)
	checkModulesDPresent(t, "", p)
	checkHintsInputsD(t, "hints.inputs.d", hintsInputsDFilePattern, p)
	checkLicensesPresent(t, "licenses/", p)

	if strings.Contains(file, "-complete") {
		checkCompleteDocker(t, file)
	}

	name, err := dockerName(file, info.Config.Labels)
	if err != nil {
		t.Errorf("error constructing docker name: %v", err)
		return "", -1
	}

	return name, info.Size
}

func dockerName(file string, labels map[string]string) (string, error) {
	version, found := labels["version"]
	if !found {
		return "", errors.New("version label not found")
	}

	parts := strings.Split(file, "/")
	if len(parts) == 0 {
		return "", errors.New("failed to get file name parts")
	}

	lastPart := parts[len(parts)-1]
	versionIdx := strings.Index(lastPart, version)
	if versionIdx < 0 {
		return "", fmt.Errorf("version not found in nam %q", file)
	}
	return lastPart[:versionIdx-1], nil
}

func checkEdotCollectorDocker(t *testing.T, file string) (string, int64) {
	p, info, err := readDocker(t, file, true)
	if err != nil {
		t.Errorf("error reading file %v: %v", file, err)
		return "", -1
	}

	checkDockerEntryPoint(t, p, info)
	checkDockerLabels(t, p, info, file)
	checkDockerUser(t, p, info, *rootUserContainer)
	checkRequiredFilePermissions(t, p, configFilePattern, os.FileMode(0644))
	checkRequiredFilePermissions(t, p, otelcolScriptPattern, os.FileMode(0755))
	checkManifestPermissionsWithMode(t, p, os.FileMode(0644))
	checkFilePermissions(t, p, otelSamplesFilePattern, expectedManifestMode)
	checkFilePermissions(t, p, otelCollectorSpecPattern, expectedManifestMode)
	checkFilePermissions(t, p, endpointResourcesZipPattern, expectedManifestMode)
	checkModulesPresent(t, "", p)
	checkModulesDPresent(t, "", p)
	checkLicensesPresent(t, "licenses/", p)

	name, err := dockerName(file, info.Config.Labels)
	if err != nil {
		t.Errorf("error constructing docker name: %v", err)
		return "", -1
	}

	return name, info.Size
}

// checkIronbankDocker verifies the Ironbank variant. Its Dockerfile broadly
// relaxes permissions under data/ and then has to restore the component .yml
// files to 0644 (the agent refuses to start if they stay group/world writable)
// and the elastic-otel-collector binary to 0755 (it cannot be executed otherwise).
func checkIronbankDocker(t *testing.T, file string) (string, int64) {
	p, info, err := readDocker(t, file, true)
	if err != nil {
		t.Errorf("error reading file %v: %v", file, err)
		return "", -1
	}

	checkDockerEntryPoint(t, p, info)
	checkDockerUser(t, p, info, *rootUserContainer)
	checkRequiredFilePermissions(t, p, componentYmlPattern, os.FileMode(0644))
	checkRequiredFilePermissions(t, p, otelCollectorBinaryPattern, os.FileMode(0755))

	// Image labels are supplied by Ironbank from the hardening manifest, so
	// there is no version label to derive the name from.
	return "elastic-agent-ironbank", info.Size
}

func checkCompleteDocker(t *testing.T, file string) {
	p, _, err := readDocker(t, file, false)
	if err != nil {
		t.Errorf("error reading file %v: %v", file, err)
	}

	checkSyntheticsDeps(t, "usr", p)
}

// Verify that the main configuration file is installed with a 0600 file mode.
func checkConfigPermissions(t *testing.T, p *packageFile) {
	checkRequiredFilePermissions(t, p, configFilePattern, expectedConfigMode)
}

func checkFilePermissions(t *testing.T, p *packageFile, pattern *regexp.Regexp, expectedMode os.FileMode) int {
	t.Helper()
	matched := 0
	for _, entry := range p.Contents {
		if pattern.MatchString(entry.File) {
			matched++
			mode := entry.Mode.Perm()
			if expectedMode != mode {
				t.Errorf("file %v has wrong permissions: expected=%v actual=%v",
					entry.File, expectedMode, mode)
			}
		}
	}
	return matched
}

func checkRequiredFilePermissions(t *testing.T, p *packageFile, pattern *regexp.Regexp, expectedMode os.FileMode) {
	t.Run("file permissions", func(t *testing.T) {
		if matched := checkFilePermissions(t, p, pattern, expectedMode); matched == 0 {
			t.Errorf("no file found matching %v", pattern)
		}
	})
}

func checkOwner(t *testing.T, entry packageEntry, expectRoot bool) {
	should := "not "
	if expectRoot {
		should = ""
	}
	if expectRoot != (entry.UID == 0) {
		t.Errorf("file %v should %sbe owned by root user, owner=%v", entry.File, should, entry.UID)
	}
	if expectRoot != (entry.GID == 0) {
		t.Errorf("file %v should %sbe owned by root group, group=%v", entry.File, should, entry.GID)
	}
}

func checkConfigOwner(t *testing.T, p *packageFile, expectRoot bool) {
	t.Run("config file owner", func(t *testing.T) {
		for _, entry := range p.Contents {
			if configFilePattern.MatchString(entry.File) {
				checkOwner(t, entry, expectRoot)
				return
			}
		}
		t.Errorf("no config file found matching %v", configFilePattern)
	})
}

// Verify that the modules manifest.yml files are installed with a 0644 file mode.
func checkManifestPermissions(t *testing.T, p *packageFile) {
	checkManifestPermissionsWithMode(t, p, expectedManifestMode)
}

func checkManifestPermissionsWithMode(t *testing.T, p *packageFile, expectedMode os.FileMode) {
	t.Run("manifest file permissions", func(t *testing.T) {
		checkFilePermissions(t, p, manifestFilePattern, expectedMode)
	})
}

// Verify that the manifest owner is correct.
func checkManifestOwner(t *testing.T, p *packageFile, expectRoot bool) {
	t.Run("manifest file owner", func(t *testing.T) {
		for _, entry := range p.Contents {
			if manifestFilePattern.MatchString(entry.File) {
				checkOwner(t, entry, expectRoot)
			}
		}
	})
}

// Verify the permissions of the modules.d dir and its contents.
func checkModulesPermissions(t *testing.T, p *packageFile) {
	t.Run("modules.d file permissions", func(t *testing.T) {
		for _, entry := range p.Contents {
			if modulesDFilePattern.MatchString(entry.File) {
				mode := entry.Mode.Perm()
				if expectedModuleFileMode != mode {
					t.Errorf("file %v has wrong permissions: expected=%v actual=%v",
						entry.File, expectedModuleFileMode, mode)
				}
			} else if modulesDDirPattern.MatchString(entry.File) {
				mode := entry.Mode.Perm()
				if expectedModuleDirMode != mode {
					t.Errorf("file %v has wrong permissions: expected=%v actual=%v",
						entry.File, expectedModuleDirMode, mode)
				}
			}
		}
	})
}

// Verify the owner of the modules.d dir and its contents.
func checkModulesOwner(t *testing.T, p *packageFile, expectRoot bool) {
	t.Run("modules.d file owner", func(t *testing.T) {
		for _, entry := range p.Contents {
			if modulesDFilePattern.MatchString(entry.File) || modulesDDirPattern.MatchString(entry.File) {
				checkOwner(t, entry, expectRoot)
			}
		}
	})
}

// checkCloudDefendNotPresent verifies cloud-defend is absent from tar.gz packages.
// Cloud Defend is only supported in Docker images.
func checkCloudDefendNotPresent(t *testing.T, p *packageFile) {
	t.Run("cloud-defend not present", func(t *testing.T) {
		for name := range p.Contents {
			if cloudDefendPattern.MatchString(name) {
				t.Errorf("cloud-defend must not be included in tar.gz packages, found: %s", name)
			}
		}
	})
}

func checkSystemdUnitPermissions(t *testing.T, p *packageFile) {
	t.Run("systemd unit file permissions", func(t *testing.T) {
		if matched := checkFilePermissions(t, p, systemdUnitFilePattern, os.FileMode(0644)); matched == 0 {
			t.Errorf("no systemd unit file found matching %v", systemdUnitFilePattern)
		}
	})
}

// Verify that modules folder is present and has module files in
func checkModulesPresent(t *testing.T, prefix string, p *packageFile) {
	if *modules {
		checkModules(t, "modules", prefix, modulesDirPattern, p)
	}
}

// Verify that modules.d folder is present and has module files in
func checkModulesDPresent(t *testing.T, prefix string, p *packageFile) {
	if *modulesd {
		checkModules(t, "modules.d", prefix, modulesDFilePattern, p)
	}
}

func checkMonitorsDPresent(t *testing.T, prefix string, p *packageFile) {
	if *monitorsd {
		checkMonitors(t, "monitors.d", prefix, monitorsDFilePattern, p)
	}
}

func checkHintsInputsD(t *testing.T, name string, r *regexp.Regexp, p *packageFile) {
	t.Run(fmt.Sprintf("%s contents", name), func(t *testing.T) {
		total := 0
		for _, entry := range p.Contents {
			if r.MatchString(entry.File) {
				total++
			}
		}

		if total == 0 {
			t.Errorf("no hints inputs found under %s", name)
		}
	})
}

func checkModules(t *testing.T, name, prefix string, r *regexp.Regexp, p *packageFile) {
	t.Run(fmt.Sprintf("%s %s contents", p.Name, name), func(t *testing.T) {
		minExpectedModules := *minModules
		total := 0
		for _, entry := range p.Contents {
			if strings.HasPrefix(entry.File, prefix) && r.MatchString(entry.File) {
				total++
			}
		}

		if total < minExpectedModules {
			t.Errorf("not enough modules found under %s: actual=%d, expected>=%d",
				name, total, minExpectedModules)
		}
	})
}

func checkMonitors(t *testing.T, name, prefix string, r *regexp.Regexp, p *packageFile) {
	t.Run(fmt.Sprintf("%s %s contents", p.Name, name), func(t *testing.T) {
		minExpectedModules := 1
		total := 0
		for _, entry := range p.Contents {
			if strings.HasPrefix(entry.File, prefix) && r.MatchString(entry.File) {
				total++
			}
		}

		if total < minExpectedModules {
			t.Errorf("not enough monitors found under %s: actual=%d, expected>=%d",
				name, total, minExpectedModules)
		}
	})
}

func checkLicensesPresent(t *testing.T, prefix string, p *packageFile) {
	for _, licenseFile := range licenseFiles {
		t.Run("License file "+licenseFile, func(t *testing.T) {
			for _, entry := range p.Contents {
				if strings.HasPrefix(entry.File, prefix) && strings.HasSuffix(entry.File, "/"+licenseFile) {
					return
				}
			}
			if prefix != "" {
				t.Fatalf("not found under %s", prefix)
			}
			t.Fatal("not found")
		})
	}
}

func checkSyntheticsDeps(t *testing.T, prefix string, p *packageFile) {
	syntheticsDeps := []string{"node", "npm", "elastic-synthetics", "chrome"}
	for _, dep := range syntheticsDeps {
		t.Run("Binary file "+dep, func(t *testing.T) {
			for _, entry := range p.Contents {
				if strings.HasPrefix(entry.File, prefix) && strings.HasSuffix(entry.File, "/"+dep) {
					return
				}
			}
			if prefix != "" {
				t.Fatalf("%s not found under %s", dep, prefix)
			}
			t.Fatal("not found")
		})
	}
}

func checkDockerEntryPoint(t *testing.T, p *packageFile, info *dockerInfo) {
	expectedMode := os.FileMode(0755)

	t.Run("entrypoint", func(t *testing.T) {
		if len(info.Config.Entrypoint) == 0 {
			t.Fatal("no entrypoint")
		}

		entrypoint := info.Config.Entrypoint[0]
		if strings.HasPrefix(entrypoint, "/") {
			entrypoint := strings.TrimPrefix(entrypoint, "/")
			entry, found := p.Contents[entrypoint]
			if !found {
				t.Fatalf("%s entrypoint not found in docker", entrypoint)
			}
			if mode := entry.Mode.Perm(); mode != expectedMode {
				t.Fatalf("%s entrypoint mode is %s, expected: %s", entrypoint, mode, expectedMode)
			}
		} else {
			t.Fatal("TODO: check if binary is in $PATH")
		}
	})
}

func checkDockerLabels(t *testing.T, p *packageFile, info *dockerInfo, file string) {
	vendor := info.Config.Labels["org.label-schema.vendor"]
	if vendor != "Elastic" {
		return
	}

	t.Run("license labels", func(t *testing.T) {
		expectedLicense := "Elastic License"
		ossPrefix := strings.Join([]string{
			info.Config.Labels["org.label-schema.name"],
			"oss",
			info.Config.Labels["org.label-schema.version"],
		}, "-")
		if strings.HasPrefix(filepath.Base(file), ossPrefix) {
			expectedLicense = "ASL 2.0"
		}
		licenseLabels := []string{
			"license",
			"org.label-schema.license",
		}
		for _, licenseLabel := range licenseLabels {
			if license, present := info.Config.Labels[licenseLabel]; !present || license != expectedLicense {
				t.Errorf("unexpected license label %s: %s", licenseLabel, license)
			}
		}
	})

	t.Run("required labels", func(t *testing.T) {
		// From https://redhat-connect.gitbook.io/partner-guide-for-red-hat-openshift-and-container/program-on-boarding/technical-prerequisites
		requiredLabels := []string{"name", "vendor", "version", "release", "summary", "description"}
		for _, label := range requiredLabels {
			if value, present := info.Config.Labels[label]; !present || value == "" {
				t.Errorf("missing required label %s", label)
			}
		}
	})
}

func checkDockerUser(t *testing.T, p *packageFile, info *dockerInfo, expectRoot bool) {
	t.Run("user", func(t *testing.T) {
		if expectRoot != (info.Config.User == rootUser) {
			t.Errorf("unexpected docker user: %s", info.Config.User)
		}
	})
}

// nonGoFIPSComponents lists the components of the FIPS packages that are not Go
// binaries, so carry no Go build info to check. Their FIPS mode comes from their
// own build (Elastic Defend uses the OpenSSL FIPS provider), not from GOFIPS140.
// They are still checked to be present and executable.
var nonGoFIPSComponents = map[string]bool{
	"endpoint-security": true,
}

func checkFIPS(t *testing.T, agentPackageRootDir string) {
	extractedPackageDir := getExtractedPackageDir(agentPackageRootDir, t)
	t.Logf("Checking agent binary in %q for FIPS compliance", extractedPackageDir)
	m := parseManifest(t, extractedPackageDir)
	versionedHome := m.Package.VersionedHome
	versionedHomePath := filepath.Join(extractedPackageDir, versionedHome)
	require.DirExistsf(t, versionedHomePath, " versiondedHome directory %q not found in %q", versionedHome, extractedPackageDir)
	binaryPath := filepath.Join(extractedPackageDir, versionedHome, "elastic-agent") // TODO eventually we will need to support .exe as well
	require.FileExistsf(t, binaryPath, "Unable to find elastic-agent executable in versioned home in %q", extractedPackageDir)

	// On darwin <versionedHome>/elastic-agent is a shell script (templates/darwin/elastic-agent.tmpl),
	// the Go binary lives inside the app bundle.
	darwinBinaryPath := filepath.Join(versionedHomePath, "elastic-agent.app", "Contents", "MacOS", "elastic-agent")
	if _, err := os.Stat(darwinBinaryPath); err == nil {
		binaryPath = darwinBinaryPath
	}

	binaries := []string{binaryPath}
	componentsDir := filepath.Join(versionedHomePath, "components")
	entries, err := filepath.Glob(filepath.Join(componentsDir, "*.spec.yml"))
	require.NoError(t, err)
	for _, dirEntry := range entries {
		componentBinary := strings.TrimSuffix(dirEntry, ".spec.yml")
		binaries = append(binaries, componentBinary)
	}

	// The osquery extension is a Go binary that has no spec file.
	osqueryExtension := filepath.Join(componentsDir, "osquery-extension.ext")
	if _, err := os.Stat(osqueryExtension); err == nil {
		binaries = append(binaries, osqueryExtension)
	}

	for _, binary := range binaries {
		binaryRelPath, err := filepath.Rel(agentPackageRootDir, binary)
		require.NoError(t, err)
		t.Run(binaryRelPath, func(t *testing.T) {
			fileInfo, err := os.Stat(binary)
			require.NoErrorf(t, err, "error collecting info on component %s", binary)
			require.Truef(t, fileInfo.Mode().IsRegular() && (fileInfo.Mode().Perm()&0111 > 0), "component %s exists and has a spec file but it's not an executable regular file", binary)

			if nonGoFIPSComponents[filepath.Base(binary)] {
				t.Skipf("%s is not a Go binary; its FIPS mode comes from its own build", filepath.Base(binary))
			}

			info, err := buildinfo.ReadFile(binary)
			require.NoError(t, err)

			foundTags := false
			foundFIPS := false
			foundFIPSDefault := false
			for _, setting := range info.Settings {
				switch setting.Key {
				case "-tags":
					foundTags = true
					require.Contains(t, setting.Value, "requirefips")
					continue
				case "GOFIPS140":
					foundFIPS = true
					// Go embeds a commit hash suffix (e.g. v1.0.0-c2097c7c), so check by prefix.
					require.True(t, strings.HasPrefix(setting.Value, "v1.0.0"), "GOFIPS140 must reference the certified module version v1.0.0, got: %s", setting.Value)
					continue
				case "DefaultGODEBUG":
					for _, entry := range strings.Split(setting.Value, ",") {
						// Accept both "on" (default when GOFIPS140 is set) and "only" (stricter
						// mode set via //go:debug fips140=only, which disallows non-FIPS fallbacks).
						if key, val, ok := strings.Cut(entry, "="); ok && key == "fips140" && (val == "on" || val == "only") {
							foundFIPSDefault = true
							break
						}
					}
					continue
				}
			}

			require.True(t, foundTags, "Did not find -tags within binary version information")
			require.True(t, foundFIPS, "Did not find GOFIPS140 within binary version information")
			require.True(t, foundFIPSDefault, "Did not find fips140=on or fips140=only in DefaultGODEBUG — binary will not enforce FIPS mode at runtime")
		})
	}
}

// ensureNoBuildIDLinks checks for regressions related to
// https://github.com/elastic/beats/issues/12956.
func ensureNoBuildIDLinks(t *testing.T, p *packageFile) {
	t.Run(fmt.Sprintf("%s no build_id links", p.Name), func(t *testing.T) {
		for name := range p.Contents {
			if strings.Contains(name, "/usr/lib/.build-id") {
				t.Error("found unexpected /usr/lib/.build-id in package")
			}
		}
	})
}

// Helpers

type packageFile struct {
	Name     string
	Contents map[string]packageEntry
}

type packageEntry struct {
	File string
	UID  int
	GID  int
	Mode os.FileMode
}

func getFiles(t *testing.T, pattern *regexp.Regexp) []string {
	matches, err := filepath.Glob(*files)
	if err != nil {
		t.Fatal(err)
	}

	files := matches[:0]
	for _, f := range matches {
		if pattern.MatchString(filepath.Base(f)) {
			files = append(files, f)
		}
	}
	return files
}

func readRPM(rpmFile string) (*packageFile, *rpm.Package, error) {
	p, err := rpm.Open(rpmFile)
	if err != nil {
		return nil, nil, err
	}

	contents := p.Files()
	pf := &packageFile{Name: filepath.Base(rpmFile), Contents: map[string]packageEntry{}}

	for _, file := range contents {
		if excludedPathsPattern.MatchString(file.Name()) {
			continue
		}
		pe := packageEntry{
			File: file.Name(),
			Mode: file.Mode(),
		}
		if file.Owner() != rootUser {
			// not 0
			pe.UID = 123
			pe.GID = 123
		}
		pf.Contents[file.Name()] = pe
	}

	return pf, p, nil
}

// readDeb reads the data.tar.gz file from the .deb.
func readDeb(debFile string, dataBuffer *bytes.Buffer) (*packageFile, error) {
	file, err := os.Open(debFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	arReader := ar.NewReader(file)
	for {
		header, err := arReader.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}

		if strings.HasPrefix(header.Name, "data.tar.gz") {
			dataBuffer.Reset()
			_, err := io.Copy(dataBuffer, arReader)
			if err != nil {
				return nil, err
			}

			gz, err := gzip.NewReader(dataBuffer)
			if err != nil {
				return nil, err
			}
			defer gz.Close()

			return readTarContents(filepath.Base(debFile), gz)
		}
	}

	return nil, io.EOF
}

func readTar(tarFile string) (*packageFile, error) {
	file, err := os.Open(tarFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var fileReader io.ReadCloser = file
	if strings.HasSuffix(tarFile, ".gz") {
		if fileReader, err = gzip.NewReader(file); err != nil {
			return nil, err
		}
		defer fileReader.Close()
	}

	return readTarContents(filepath.Base(tarFile), fileReader)
}

func readTarContents(tarName string, data io.Reader) (*packageFile, error) {
	tarReader := tar.NewReader(data)

	p := &packageFile{Name: tarName, Contents: map[string]packageEntry{}}
	for {
		header, err := tarReader.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if excludedPathsPattern.MatchString(header.Name) {
			continue
		}
		if _, found := p.Contents[header.Name]; found {
			return nil, fmt.Errorf("duplicate entry %q in %s", header.Name, tarName)
		}
		p.Contents[header.Name] = packageEntry{
			File: header.Name,
			UID:  header.Uid,
			GID:  header.Gid,
			Mode: os.FileMode(header.Mode), //nolint:gosec // Reason: header.Mode should never overflow from int64 -> uint32
		}
	}

	return p, nil
}

// inspector is a file contents inspector. It vets the contents of the file
// within a package for a requirement and returns an error if it is not met.
type inspector func(pkg, file string, contents io.Reader) error

func readZip(t *testing.T, zipFile string, inspectors ...inspector) (*packageFile, error) {
	r, err := openZip(zipFile)
	if err != nil {
		return nil, fmt.Errorf("opening zip: %w", err)
	}
	defer r.Close()

	p := &packageFile{Name: filepath.Base(zipFile), Contents: map[string]packageEntry{}}
	for _, f := range r.File {
		if excludedPathsPattern.MatchString(f.Name) {
			continue
		}
		if _, found := p.Contents[f.Name]; found {
			return nil, fmt.Errorf("duplicate entry %q in %s", f.Name, zipFile)
		}
		p.Contents[f.Name] = packageEntry{
			File: f.Name,
			Mode: f.Mode(),
		}
		for _, inspect := range inspectors {
			r, err := f.Open()
			if err != nil {
				t.Errorf("failed to open %s in %s: %v", f.Name, zipFile, err)
				break
			}
			err = inspect(zipFile, f.Name, r)
			if err != nil {
				t.Error(err)
			}
			r.Close()
		}
	}

	return p, nil
}

func openZip(zipFile string) (*zip.ReadCloser, error) {
	r, err := zip.OpenReader(zipFile)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func readDocker(t *testing.T, dockerFile string, filterWorkingDir bool) (*packageFile, *dockerInfo, error) {
	t.Helper()

	// Decompress the .tar.gz file, go-containerregistry wants uncompressed here
	f, err := os.Open(dockerFile)
	require.NoError(t, err)

	gz, err := gzip.NewReader(f)
	require.NoError(t, err)

	_, dockerFileName := path.Split(dockerFile)

	tempDir := t.TempDir()
	uncompressed, err := os.CreateTemp(tempDir, dockerFileName)
	require.NoError(t, err)

	_, err = io.CopyN(uncompressed, gz, 10*units.GiB) // setting a maximum because gosec complains otherwise
	if !errors.Is(err, io.EOF) {
		require.NoError(t, err)
	}
	require.NoError(t, uncompressed.Close())

	// Load the Docker image tarball using go-containerregistry
	img, err := tarball.ImageFromPath(uncompressed.Name(), nil)
	require.NoError(t, err, "failed to load Docker image from %s", dockerFile)

	// Get the config file which contains entrypoint, labels, user, workingDir
	configFile, err := img.ConfigFile()
	require.NoError(t, err, "failed to get config file from image")

	imgSize, err := img.Size()
	require.NoError(t, err, "failed to get image size")
	info := &dockerInfo{
		Size: imgSize,
	}
	info.Config.Entrypoint = configFile.Config.Entrypoint
	info.Config.Labels = configFile.Config.Labels
	info.Config.User = configFile.Config.User
	info.Config.WorkingDir = configFile.Config.WorkingDir

	require.NotZero(t, len(info.Config.Entrypoint), "no entrypoint")
	workingDir := info.Config.WorkingDir
	entrypoint := info.Config.Entrypoint[0]

	// Get all layers and read their contents
	layers, err := img.Layers()
	require.NoError(t, err, "failed to get layers from image")

	// Read layers in order and for each file keep only the entry seen in the later layer
	p := &packageFile{Name: filepath.Base(dockerFile), Contents: map[string]packageEntry{}}
	for _, layer := range layers {
		rc, err := layer.Uncompressed()
		require.NoError(t, err, "failed to get uncompressed layer")

		tarReader := tar.NewReader(rc)
		for {
			header, err := tarReader.Next()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				assert.NoError(t, rc.Close())
				require.NoError(t, err)
			}

			name := header.Name
			if excludedPathsPattern.MatchString(name) {
				continue
			}

			entry := packageEntry{
				File: name,
				UID:  header.Uid,
				GID:  header.Gid,
				Mode: header.FileInfo().Mode(),
			}

			// Check only files in working dir and entrypoint
			if !filterWorkingDir || strings.HasPrefix("/"+name, workingDir) || "/"+name == entrypoint {
				p.Contents[name] = entry
			}
			// Add also licenses
			for _, licenseFile := range licenseFiles {
				if strings.Contains(name, licenseFile) {
					p.Contents[name] = entry
				}
			}
		}
		assert.NoError(t, rc.Close())
	}

	require.NotZero(t, len(p.Contents), fmt.Sprintf("no files found in docker working directory (%s)", info.Config.WorkingDir))
	return p, info, nil
}

type dockerInfo struct {
	Config struct {
		Entrypoint []string
		Labels     map[string]string
		User       string
		WorkingDir string
	} `json:"config"`
	Size int64
}

func checkSha512PackageHash(t *testing.T, packageFile string) {
	t.Run("check hash file", func(t *testing.T) {
		expectedHashFile := packageFile + ".sha512"
		require.FileExists(t, expectedHashFile, "hash file for package %q should exist with name %q", packageFile, expectedHashFile)

		// calculate SHA512 hash for the file
		hashFile, err := os.Open(expectedHashFile)
		require.NoError(t, err, "hash file should be readable")

		checksumsMap := readHashFile(t, hashFile)

		packageBaseName := filepath.Base(packageFile)
		require.Containsf(t, checksumsMap, packageBaseName, "checksum file should contain an entry for %q", packageBaseName)

		// compare checksum entry with actual package hash
		checksum := calculateChecksum(t, packageFile, sha512.New())

		assert.Equalf(t, checksum, checksumsMap[packageBaseName], "checksum for file %q does not match", packageFile)
	})
}

func calculateChecksum(t *testing.T, file string, hasher hash.Hash) string {

	input, err := os.Open(file)
	require.NoErrorf(t, err, "error opening input file %q", file)

	defer func(input *os.File) {
		errClose := input.Close()
		assert.NoErrorf(t, errClose, "error closing input file %q", file)
	}(input)

	_, err = io.Copy(hasher, input)
	require.NoError(t, err, "error reading file to calculate hash")

	return hex.EncodeToString(hasher.Sum(nil))
}

// readHashFile return a map of {filename, hash} reading a .sha512 file.
// If any line has not exactly 2 tokens separated by white spaces, it will fail the test.
// When it's done reading it will close the reader
func readHashFile(t *testing.T, reader io.ReadCloser) map[string]string {

	defer func(reader io.ReadCloser) {
		err := reader.Close()
		assert.NoError(t, err, "error closing hash file reader")
	}(reader)

	checksums := map[string]string{}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Fields(line)
		if len(parts) != 2 {
			// Fail test because it's malformed.
			assert.Failf(t, "malformed line %q in hash file", line)
			continue
		}
		filename := strings.TrimLeft(parts[1], "*")
		checksum := parts[0]
		checksums[filename] = checksum
	}

	return checksums
}
