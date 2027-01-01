// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package upgrade

import (
	"context"
	goerrors "errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	filecopy "github.com/otiai10/copy"
	"go.elastic.co/apm/v2"

	"github.com/elastic/beats/v7/pkg/transport/httpcommon"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/filelock"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/reexec"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/artifact"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/artifact/download"
	upgradeErrors "github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/artifact/download/errors"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/ttl"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
	"github.com/elastic/elastic-agent/internal/pkg/agent/install"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker"
	fleetclient "github.com/elastic/elastic-agent/internal/pkg/fleetapi/client"
	"github.com/elastic/elastic-agent/internal/pkg/release"
	"github.com/elastic/elastic-agent/pkg/control/v2/client"
	"github.com/elastic/elastic-agent/pkg/control/v2/cproto"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
	agtversion "github.com/elastic/elastic-agent/pkg/version"
	currentagtversion "github.com/elastic/elastic-agent/version"
)

const (
	AgentName          = "elastic-agent"
	HashLen            = 6
	agentCommitFile    = ".elastic-agent.active.commit"
	runDirMod          = 0770
	snapshotSuffix     = "-SNAPSHOT"
	watcherMaxWaitTime = 30 * time.Second
	fipsPrefix         = "-fips"
)

var (
	ErrWatcherNotStarted    = errors.New("watcher did not start in time")
	ErrUpgradeSameVersion   = errors.New("upgrade did not occur because it is the same version")
	ErrNonFipsToFips        = errors.New("cannot switch to fips mode when upgrading")
	ErrFipsToNonFips        = errors.New("cannot switch to non-fips mode when upgrading")
	ErrNilUpdateMarker      = errors.New("loaded a nil update marker")
	ErrEmptyRollbackVersion = errors.New("rollback version is empty")
	ErrNoRollbacksAvailable = errors.New("no rollbacks available")
	ErrAgentInstallNotFound = errors.New("agent install descriptor not found")
	// Version_9_3_0_SNAPSHOT is the minimum version for manual rollback and rollback reason
	Version_9_3_0_SNAPSHOT = agtversion.NewParsedSemVer(9, 3, 0, "SNAPSHOT", "")
	// Version_9_4_0_SNAPSHOT is the minimum version that manages the Windows Add/Remove Programs registry entry
	Version_9_4_0_SNAPSHOT = agtversion.NewParsedSemVer(9, 4, 0, "SNAPSHOT", "")
)

type artifactDownloadHandler interface {
	downloadArtifact(ctx context.Context, target artifact.Artifact, sources []string, upgradeDetails *details.Details, skipVerifyOverride, skipDefaultPgp bool, pgpBytes ...string) (_ string, err error)
	withFleetServerURI(fleetServerURI string)
	withFleetTransport(fleetTransport httpcommon.HTTPTransportSettings)
}
type unpackHandler interface {
	unpack(version, archivePath, dataDir string, flavor string) (UnpackResult, error)
	getPackageMetadata(archivePath string) (packageMetadata, error)
}

// Types used to abstract copyActionStore, copyRunDirectory and github.com/otiai10/copy.Copy
type copyActionStoreFunc func(log *logger.Logger, newHome string) error
type copyRunDirectoryFunc func(log *logger.Logger, oldRunPath, newRunPath string) error
type fileDirCopyFunc func(from, to string, opts ...filecopy.Options) error
type markUpgradeFunc func(log *logger.Logger, dataDirPath string, updatedOn time.Time, agent, previousAgent agentInstall, action *fleetapi.ActionUpgrade, upgradeDetails *details.Details, availableRollbacks map[string]ttl.TTLMarker) error
type writeUpgradeMarkerFunc func(log *logger.Logger, dataDirPath string, updatedOn time.Time, agent, previousAgent agentInstall, action *fleetapi.ActionUpgrade, upgradeDetails *details.Details, availableRollbacks map[string]ttl.TTLMarker) error
type changeSymlinkFunc func(log *logger.Logger, topDirPath, symlinkPath, newTarget string) error
type rollbackInstallFunc func(ctx context.Context, log *logger.Logger, topDirPath, versionedHome, oldVersionedHome string, rollbackSource ttl.Source) error

// Types used to abstract stdlib functions
type mkdirAllFunc func(name string, perm fs.FileMode) error
type readFileFunc func(name string) ([]byte, error)
type writeFileFunc func(name string, data []byte, perm fs.FileMode) error

// WatcherHelper is an abstraction of operations that Upgrader will trigger on elastic-agent watcher.
// This is defined to help with Upgrader testing and verify interactions with elastic-agent watcher
type WatcherHelper interface {
	// InvokeWatcher invokes an elastic-agent watcher using the agentExecutable passed as argument
	InvokeWatcher(log *logger.Logger, agentExecutable string, additionalWatchArgs ...string) (*exec.Cmd, error)
	// SelectWatcherExecutable will return the path to the newer elastic-agent executable that will be used to invoke the
	// more recent watcher between the previous (the agent that started the upgrade) and current (the agent that will run after restart)
	// agent installation
	SelectWatcherExecutable(topDir string, previous agentInstall, current agentInstall) string
	// WaitForWatcher will listen for changes to the update marker, waiting for the elastic-agent watcher to set UPG_WATCHING state
	// in the upgrade details' metadata
	WaitForWatcher(ctx context.Context, log *logger.Logger, markerFilePath string, waitTime time.Duration) error
	// TakeOverWatcher will look for watcher processes and terminate them while at the same time trying to acquire the watcher AppLocker.
	// It will return once it managed to get the AppLocker or with an error if the lock could not be acquired.
	TakeOverWatcher(ctx context.Context, log *logger.Logger, topDir string) (*filelock.AppLocker, error)
}

// Upgrader performs an upgrade
type Upgrader struct {
	log                      *logger.Logger
	settings                 *artifact.Config
	upgradeSettings          *configuration.UpgradeConfig
	agentInfo                info.Agent
	upgradeable              bool
	fleetServerURI           string
	fleetTransport           httpcommon.HTTPTransportSettings
	markerWatcher            MarkerWatcher
	watcherHelper            WatcherHelper
	availableRollbacksSource ttl.Source

	// The following are abstractions for testability
	artifactDownloader      artifactDownloadHandler
	unpacker                unpackHandler
	isDiskSpaceLowErrorFunc func(err error) bool
	extractAgentVersion     func(metadata packageMetadata, upgradeVersion string) agentVersion
	copyActionStore         copyActionStoreFunc
	copyRunDirectory        copyRunDirectoryFunc
	writeUpgradeMarker      writeUpgradeMarkerFunc
	markUpgrade             markUpgradeFunc
	changeSymlink           changeSymlinkFunc
	rollbackInstall         rollbackInstallFunc
}

// IsUpgradeable when agent is installed and running as a service or flag was provided.
func IsUpgradeable() bool {
	// only upgradeable if running from Agent installer and running under the
	// control of the system supervisor (or built specifically with upgrading enabled)
	return reexec.CanUpgrade()
}

// NewUpgrader creates an upgrader which is capable of performing upgrade operation
func NewUpgrader(log *logger.Logger, settings *artifact.Config, upgradeConfig *configuration.UpgradeConfig, agentInfo info.Agent, watcherHelper WatcherHelper, ars ttl.Source) (*Upgrader, error) {
	return &Upgrader{
		log:                      log,
		settings:                 settings,
		upgradeSettings:          upgradeConfig,
		agentInfo:                agentInfo,
		upgradeable:              IsUpgradeable(),
		markerWatcher:            newMarkerFileWatcher(markerFilePath(paths.Data()), log),
		watcherHelper:            watcherHelper,
		availableRollbacksSource: ars,
		artifactDownloader:       newArtifactDownloader(settings, log),
		unpacker:                 newUnpacker(log),
		isDiskSpaceLowErrorFunc:  upgradeErrors.IsDiskSpaceLowError,
		extractAgentVersion:      extractAgentVersion,
		copyActionStore:          copyActionStoreProvider(os.ReadFile, os.WriteFile),
		copyRunDirectory:         copyRunDirectoryProvider(os.MkdirAll, filecopy.Copy),
		writeUpgradeMarker:       writeUpgradeMarkerProvider(),
		markUpgrade:              markUpgradeProvider(UpdateActiveCommit, os.WriteFile),
		changeSymlink:            changeSymlink,
		rollbackInstall:          rollbackInstall,
	}, nil
}

// SetClient reloads URI based on up to date fleet client
func (u *Upgrader) SetClient(c fleetclient.Sender) {
	if c == nil {
		u.log.Debug("client nil, resetting Fleet Server URI")
		u.fleetServerURI = ""
		u.artifactDownloader.withFleetServerURI("")
		u.artifactDownloader.withFleetTransport(httpcommon.HTTPTransportSettings{})
	}

	u.fleetServerURI = c.URI()
	u.log.Debugf("Set client changed URI to %s", u.fleetServerURI)
	transport := c.Transport()
	u.fleetTransport = transport
	u.artifactDownloader.withFleetServerURI(u.fleetServerURI)
	u.artifactDownloader.withFleetTransport(transport)
}

// Reload reloads the artifact configuration for the upgrader.
// As of today, December 2023, fleet-server does not send most of the configuration
// defined in artifact.Config, what will likely change in the near future.
func (u *Upgrader) Reload(rawConfig *config.Config) error {
	cfg, err := configuration.NewFromConfig(rawConfig)
	if err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	// the source URI coming from fleet which may use a different naming for sourceURI
	fleetCfg := struct {
		Sources   []string `json:"agent.download.sources" config:"agent.download.sources"`
		SourceURI string   `json:"agent.download.source_uri" config:"agent.download.source_uri"`
	}{}
	if err := rawConfig.UnpackTo(&fleetCfg); err != nil {
		return errors.New(err, "failed to unpack config during reload")
	}

	if len(fleetCfg.Sources) == 0 && fleetCfg.SourceURI != "" {
		fleetCfg.Sources = []string{fleetCfg.SourceURI}
	}

	// fleet configuration takes precedence.
	if len(fleetCfg.Sources) > 0 {
		cfg.Settings.DownloadConfig.Sources = fleetCfg.Sources
		u.log.Infof("Download sources changed from %q to %q",
			u.settings.Sources,
			cfg.Settings.DownloadConfig.Sources)
	} else if cfg.Settings.DownloadConfig.Sources == nil {
		// Sources unset, reset to the default.
		cfg.Settings.DownloadConfig.Sources = []string{artifact.DefaultSourceURI}
		u.log.Infof("Download sources reset from %q to %q",
			u.settings.Sources,
			cfg.Settings.DownloadConfig.Sources)
	}

	u.settings = cfg.Settings.DownloadConfig
	u.upgradeSettings = cfg.Settings.Upgrade

	u.artifactDownloader = newArtifactDownloader(u.settings, u.log)
	u.artifactDownloader.withFleetServerURI(u.fleetServerURI)
	u.artifactDownloader.withFleetTransport(u.fleetTransport)

	return nil
}

// Upgradeable returns true if the Elastic Agent can be upgraded.
func (u *Upgrader) Upgradeable() bool {
	return u.upgradeable
}

type agentVersion struct {
	version  string
	snapshot bool
	hash     string
	fips     bool
}

func (av agentVersion) String() string {
	buf := strings.Builder{}
	buf.WriteString(av.version)
	if av.snapshot {
		buf.WriteString(snapshotSuffix)
	}
	buf.WriteString(" (hash: ")
	buf.WriteString(av.hash)
	buf.WriteString(")")
	return buf.String()
}

func checkUpgrade(log *logger.Logger, currentVersion, newVersion agentVersion, metadata packageMetadata) error {
	// Compare the downloaded version (including git hash) to see if we need to upgrade
	// versions are the same if the numbers and hash match which may occur in a SNAPSHOT -> SNAPSHOT upgrage
	same := isSameVersion(log, currentVersion, newVersion)
	if same {
		log.Warnf("Upgrade action skipped because agent is already at version %s", currentVersion)
		return ErrUpgradeSameVersion
	}

	if currentVersion.fips && !metadata.manifest.Package.Fips {
		log.Warnf("Upgrade action skipped because FIPS-capable Agent cannot be upgraded to non-FIPS-capable Agent")
		return ErrFipsToNonFips
	}

	if !currentVersion.fips && metadata.manifest.Package.Fips {
		log.Warnf("Upgrade action skipped because non-FIPS-capable Agent cannot be upgraded to FIPS-capable Agent")
		return ErrNonFipsToFips
	}

	return nil
}

// downloaderWithProxy returns a downloader that uses proxyURL for this upgrade.
// The upgrader settings are copied, so the configured proxy is left untouched.
func (u *Upgrader) downloaderWithProxy(proxyURL *httpcommon.ProxyURI) artifactDownloadHandler {
	settings := *u.settings
	settings.Proxy.URL = proxyURL
	settings.Proxy.Disable = false
	d := newArtifactDownloader(&settings, u.log)
	d.withFleetServerURI(u.fleetServerURI)
	d.withFleetTransport(u.fleetTransport)
	return d
}

// Upgrade upgrades running agent, function returns shutdown callback that must be called by reexec.
func (u *Upgrader) Upgrade(ctx context.Context, version string, rollback bool, sources []string, action *fleetapi.ActionUpgrade, det *details.Details, skipVerifyOverride bool, skipDefaultPgp bool, pgpBytes []string, opts ...Option) (_ reexec.ShutdownCallbackFn, err error) {

	var uOpts upgradeOptions
	for _, opt := range opts {
		opt(&uOpts)
	}

	if rollback {
		return u.rollbackToPreviousVersion(ctx, paths.Top(), time.Now(), version, action)
	}

	u.log.Infow("Upgrading agent", "version", version, "sources", sources)
	var markerWritten bool
	// postSymlinkPhase is set immediately after changeSymlink succeeds.
	// Once the symlink points at the new install any failure must preserve the upgrade marker so the failure can be reported to Fleet, and restore active.commit if markUpgrade has already updated it.
	var postSymlinkPhase bool
	// activeCommitModified is set just before markUpgrade rewrites active.commit.
	// The defer uses it to skip the restore when the file was never touched.
	var activeCommitModified bool
	// Read active.commit from disk; ensures the defer restores the correct pre-upgrade hash
	// even if the running binary's embedded hash is empty or stale.
	previousCommitBytes, readErr := os.ReadFile(filepath.Join(paths.Top(), agentCommitFile))
	previousCommit := release.Commit() // fallback if the file cannot be read
	if readErr == nil {
		if s := strings.TrimSpace(string(previousCommitBytes)); s != "" {
			previousCommit = s
		} else {
			u.log.Warnw("active.commit exists but is empty; using in-memory commit hash as fallback")
		}
	} else if goerrors.Is(readErr, os.ErrNotExist) {
		u.log.Debugw("active.commit not found before upgrade; using in-memory commit hash as fallback",
			"error.message", readErr)
	} else {
		u.log.Warnw("could not read active.commit before upgrade; using in-memory commit hash as fallback",
			"error.message", readErr)
	}
	cleanupPaths := []string{}
	defer func() {
		if err != nil {
			// Add the disk space error to the error chain if it is a disk space error
			// so that we can use errors.As to check for it
			var diskSpaceLowErr upgradeErrors.DiskSpaceLowError
			if u.isDiskSpaceLowErrorFunc(err) && !goerrors.As(err, &diskSpaceLowErr) {
				err = goerrors.Join(err, upgradeErrors.DiskSpaceLowError{})
			}

			// If there is an error, we need to clean up downloads and any
			// extracted agent files.
			for _, path := range cleanupPaths {
				rmErr := os.RemoveAll(path)
				if rmErr != nil {
					u.log.Errorw("error removing path during upgrade cleanup", "error.message", rmErr, "path", path)
					err = goerrors.Join(err, rmErr)
				}
			}
			if markerWritten && !postSymlinkPhase {
				// Remove the pre-unpack marker: the symlink was never flipped so the watcher
				// has nothing useful to watch, and active.commit was not rewritten, so the
				// marker cannot be used for Fleet ack. Leaving it would block the next upgrade.
				if cleanMarkerErr := CleanMarker(u.log, paths.Data()); cleanMarkerErr != nil {
					u.log.Warnw("failed to clean upgrade marker during upgrade cleanup", "error.message", cleanMarkerErr)
				}
			}
			if activeCommitModified {
				// Restore active.commit: markUpgrade rewrote it to the new hash
				// but rollbackInstall only reverts the symlink, not active.commit.
				if previousCommit == "" {
					u.log.Warnw("skipping active.commit restore: pre-upgrade commit hash is unknown")
				} else {
					if restoreErr := UpdateActiveCommit(u.log, paths.Top(), previousCommit, os.WriteFile); restoreErr != nil {
						u.log.Warnw("failed to restore active commit during upgrade cleanup", "error.message", restoreErr)
					}
				}
			}
		}
	}()

	currentVersion := agentVersion{
		version:  release.Version(),
		snapshot: release.Snapshot(),
		hash:     release.Commit(),
		fips:     release.FIPSDistribution(),
	}

	// Compare versions and exit before downloading anything if the upgrade
	// is for the same release version that is currently running
	if isSameReleaseVersion(u.log, currentVersion, version) {
		u.log.Warnf("Upgrade action skipped because agent is already at version %s", currentVersion)
		return nil, ErrUpgradeSameVersion
	}

	// Inform the Upgrade Marker Watcher that we've started upgrading. Note that this
	// is only possible to do in-memory since, today, the  process that's initiating
	// the upgrade is the same as the Agent process in which the Upgrade Marker Watcher is
	// running. If/when, in the future, the process initiating the upgrade is separated
	// from the Agent process in which the Upgrade Marker Watcher is running, such in-memory
	// communication will need to be replaced with inter-process communication (e.g. via
	// a file, e.g. the Upgrade Marker file or something else).
	u.markerWatcher.SetUpgradeStarted()

	span, ctx := apm.StartSpan(ctx, "upgrade", "app.internal")
	defer span.End()

	err = cleanNonMatchingVersionsFromDownloads(u.log, u.agentInfo.Version())
	if err != nil {
		u.log.Errorw("Unable to clean downloads before update", "error.message", err, "downloads.path", paths.Downloads())
	}

	currentVersionedHome, err := filepath.Rel(paths.Top(), paths.Home())
	if err != nil {
		return nil, fmt.Errorf("calculating home path relative to top, home: %q top: %q : %w", paths.Home(), paths.Top(), err)
	}

	_, err = CleanAvailableRollbacks(u.log, u.availableRollbacksSource, paths.Top(), currentVersionedHome, time.Now(), CleanupAllRollbacks)
	if err != nil {
		if !goerrors.Is(err, errCleanupDegraded) {
			u.log.Warnw("Unable to clean all available rollbacks", "error.message", err)
		} else {
			if !isDegradedOnly(err) {
				u.log.Warnw("Startup rollback cleanup had filesystem errors in degraded state", "error.message", err)
			}
			u.log.Infow("Startup rollback cleanup ran in degraded state; some directories may not have been removed")
		}
	}
	// Reset err: cleanup errors are logged above and must not propagate via the named return.
	err = nil

	det.SetState(details.StateDownloading)

	parsedVersion, err := agtversion.ParseVersion(version)
	if err != nil {
		return nil, fmt.Errorf("error parsing version %q: %w", version, err)
	}

	target, err := newAgentArtifact(parsedVersion)
	if err != nil {
		return nil, fmt.Errorf("failed to build agent artifact: %w", err)
	}

	downloader := u.artifactDownloader
	if uOpts.proxyURL != nil {
		downloader = u.downloaderWithProxy(uOpts.proxyURL)
	}
	archivePath, err := downloader.downloadArtifact(ctx, target, sources, det, skipVerifyOverride, skipDefaultPgp, pgpBytes...)
	cleanupPaths = append(cleanupPaths, getInstallReservation())

	// If the artifactPath is not empty, then the artifact was downloaded.
	// There may still be an error in the download process, so we need to add
	// the archive and hash path to the cleanup slice.
	if archivePath != "" {
		archiveHashPath := download.AddHashExtension(archivePath)
		cleanupPaths = append(cleanupPaths, archivePath, archiveHashPath)
	}

	if err != nil {
		// Run the same pre-upgrade cleanup task to get rid of any newly downloaded files
		// This may have an issue if users are upgrading to the same version number.
		if dErr := cleanNonMatchingVersionsFromDownloads(u.log, u.agentInfo.Version()); dErr != nil {
			u.log.Errorw("Unable to remove file after verification failure", "error.message", dErr)
		}

		return nil, err
	}

	det.SetState(details.StateExtracting)

	metadata, err := u.unpacker.getPackageMetadata(archivePath)
	if err != nil {
		return nil, fmt.Errorf("reading metadata for elastic agent version %s package %q: %w", version, archivePath, err)
	}

	newVersion := u.extractAgentVersion(metadata, version)
	if err := checkUpgrade(u.log, currentVersion, newVersion, metadata); err != nil {
		return nil, fmt.Errorf("cannot upgrade the agent: %w", err)
	}

	// Derive the target directory from metadata before unpacking so the writeUpgradeMarker call that follows
	// can protect it from cleanup before the directory exists.
	if len(metadata.hash) < HashLen {
		return nil, fmt.Errorf("archive metadata hash %q is shorter than the expected minimum of %d characters", metadata.hash, HashLen)
	}
	newVersionedHome := predictVersionedHomeFromMetadata(metadata)
	// getPackageMetadata already rejects a manifest with empty VersionedHome, so this
	// path is unreachable in practice; kept as defence against future changes.
	if newVersionedHome == "" {
		return nil, fmt.Errorf("predicted versioned home is empty for package %q (manifest present: %v); cannot determine upgrade target", archivePath, metadata.manifest != nil)
	}
	newHome := filepath.Join(paths.Top(), newVersionedHome)

	rollbackWindow := disableRollbackWindow
	if u.upgradeSettings != nil && u.upgradeSettings.Rollback != nil {
		rollbackWindow = u.upgradeSettings.Rollback.Window
	}

	previousParsedVersion := currentagtversion.GetParsedAgentPackageVersion()
	previous := agentInstall{
		parsedVersion: previousParsedVersion,
		version:       release.VersionWithSnapshot(),
		hash:          previousCommit, // use disk-read value so dev builds (empty release.Commit()) produce a valid marker
		versionedHome: currentVersionedHome,
	}
	current := agentInstall{
		parsedVersion: parsedVersion,
		version:       version,
		hash:          metadata.hash[:HashLen],
		versionedHome: newVersionedHome,
	}
	availableRollbacks := getAvailableRollbacks(rollbackWindow, time.Now(), previous, current)

	installReservation := getInstallReservation()

	if err := shrinkDiskSpaceReservation(installReservation, int64(MarkerSize)); err != nil {
		return nil, err
	}

	// Write the marker before unpacking so newVersionedHome is protected from cleanup during the upgrade.
	// RollbacksAvailable is nil here: TTL entries are written after the symlink flips, and previous rollbacks were already removed at the start of Upgrade().
	if err = u.writeUpgradeMarker(u.log, paths.Data(), time.Now(), current, previous, action, det, nil); err != nil {
		return nil, fmt.Errorf("writing upgrade marker: %w", err)
	}
	markerWritten = true
	// newHome may not exist yet; os.RemoveAll in the defer is a no-op on a missing path.
	cleanupPaths = append(cleanupPaths, newHome)

	u.log.Infow("Unpacking agent package", "version", newVersion)

	// no default flavor, keep everything in case flavor is not specified;
	// in case of error fallback to keep-all
	detectedFlavor, err := install.UsedFlavor(paths.Top(), "")
	if err != nil {
		u.log.Warnf("error encountered when detecting used flavor with top path %q: %v", paths.Top(), err)
	}
	u.log.Debugf("detected used flavor: %q", detectedFlavor)

	if err := os.Remove(installReservation); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("could not remove disk space reservation file %s: %w", installReservation, err)
	}

	unpackRes, err := u.unpacker.unpack(version, archivePath, paths.Data(), detectedFlavor)

	// If VersionedHome is empty then unpack has not started unpacking the
	// archive yet. There's nothing to clean up. Return the error.
	if unpackRes.VersionedHome == "" {
		return nil, goerrors.Join(err, fmt.Errorf("versionedhome is empty: %v", unpackRes))
	}

	// The pre-unpack marker was written for newVersionedHome; a mismatch would leave it protecting the wrong directory.
	if filepath.Clean(unpackRes.VersionedHome) != filepath.Clean(newVersionedHome) {
		// Add the actual unpacked path to cleanupPaths so the defer removes it.
		cleanupPaths = append(cleanupPaths, filepath.Join(paths.Top(), unpackRes.VersionedHome))
		mismatchErr := fmt.Errorf("unpack placed files at %q but metadata predicted %q", unpackRes.VersionedHome, newVersionedHome)
		u.log.Errorw("Rolling back: unpack destination mismatch", "error.message", mismatchErr)
		return nil, goerrors.Join(err, mismatchErr)
	}

	if err != nil {
		return nil, err
	}

	if err := u.copyActionStore(u.log, newHome); err != nil {
		return nil, fmt.Errorf("failed to copy action store: %w", err)
	}

	newRunPath := filepath.Join(newHome, "run")
	oldRunPath := filepath.Join(paths.Run())

	if err := u.copyRunDirectory(u.log, oldRunPath, newRunPath); err != nil {
		return nil, fmt.Errorf("failed to copy run directory: %w", err)
	}

	det.SetState(details.StateReplacing)

	symlinkPath := filepath.Join(paths.Top(), AgentName)

	// paths.BinaryPath properly derives the binary directory depending on the platform. The path to the binary for macOS is inside of the app bundle.
	newPath := paths.BinaryPath(filepath.Join(paths.Top(), newVersionedHome), AgentName)

	// All go/no-go checks have passed; the upgrade is committed to completing.
	// Notify components (e.g. endpoint-security) that need to act before the
	// symlink changes. Invoking this here — not earlier — prevents spurious
	// unprotect signals when the upgrade is later aborted.
	if uOpts.preSymlinkCallback != nil {
		if err := uOpts.preSymlinkCallback(ctx, u.log, action); err != nil {
			return nil, fmt.Errorf("pre-symlink callback failed: %w", err)
		}
	}

	if err := u.changeSymlink(u.log, paths.Top(), symlinkPath, newPath); err != nil {
		u.log.Errorw("Rolling back: changing symlink failed", "error.message", err)
		rollbackErr := u.rollbackInstall(ctx, u.log, paths.Top(), newVersionedHome, currentVersionedHome, u.availableRollbacksSource)
		return nil, goerrors.Join(err, rollbackErr)
	}
	// The symlink now points at the new install. Any failure from here must preserve the upgrade marker so the failure can be reported to Fleet, and restore active.commit if markUpgrade changed it.
	postSymlinkPhase = true

	// when downgrading to a pre-9.4 agent that doesn't manage the registry entry,
	// remove it now so no stale entry is left behind
	if parsedVersion.Less(*Version_9_4_0_SNAPSHOT) {
		if err := install.RemoveUninstallEntry(); err != nil {
			u.log.Warnf("failed to remove uninstall registry entry: %v", err)
		}
	}

	// Write TTL files after the symlink has flipped: the old install is registered as a
	// rollback target only once the new install is confirmed live.
	if err = u.availableRollbacksSource.Set(availableRollbacks); err != nil {
		u.log.Errorw("Rolling back: setting ttl markers failed", "error.message", err)
		rollbackErr := u.rollbackInstall(ctx, u.log, paths.Top(), newVersionedHome, currentVersionedHome, u.availableRollbacksSource)
		return nil, goerrors.Join(err, rollbackErr)
	}

	watcherExecutable := u.watcherHelper.SelectWatcherExecutable(paths.Top(), previous, current)

	// Write the marker with the post-symlink timestamp so the watcher's grace period starts at the moment the symlink flipped.
	// markUpgrade also calls updateActiveCommit; track this so the defer restores active.commit on any subsequent failure.
	activeCommitModified = true
	if err = u.markUpgrade(u.log, paths.Data(), time.Now(), current, previous, action, det, availableRollbacks); err != nil {
		u.log.Errorw("Rolling back: refreshing upgrade marker failed", "error.message", err)
		rollbackErr := u.rollbackInstall(ctx, u.log, paths.Top(), newVersionedHome, currentVersionedHome, u.availableRollbacksSource)
		return nil, goerrors.Join(err, rollbackErr)
	}

	var watcherCmd *exec.Cmd
	if watcherCmd, err = u.watcherHelper.InvokeWatcher(u.log, watcherExecutable); err != nil {
		u.log.Errorw("Rolling back: starting watcher failed", "error.message", err)
		rollbackErr := u.rollbackInstall(ctx, u.log, paths.Top(), newVersionedHome, currentVersionedHome, u.availableRollbacksSource)
		return nil, goerrors.Join(err, rollbackErr)
	}

	watcherWaitErr := u.watcherHelper.WaitForWatcher(ctx, u.log, markerFilePath(paths.Data()), watcherMaxWaitTime)
	if watcherWaitErr != nil {
		killWatcherErr := watcherCmd.Process.Kill()
		rollbackErr := u.rollbackInstall(ctx, u.log, paths.Top(), newVersionedHome, currentVersionedHome, u.availableRollbacksSource)
		return nil, goerrors.Join(watcherWaitErr, killWatcherErr, rollbackErr)
	}

	cb := shutdownCallback(u.log, paths.Home(), release.Version(), version, filepath.Join(paths.Top(), newVersionedHome))

	// Clean everything from the downloads dir
	u.log.Infow("Removing downloads directory", "file.path", paths.Downloads())
	err = os.RemoveAll(paths.Downloads())
	if err != nil {
		u.log.Errorw("Unable to clean downloads after update", "error.message", err, "file.path", paths.Downloads())
	}

	return cb, nil
}

// Ack acks last upgrade action
func (u *Upgrader) Ack(ctx context.Context, acker acker.Acker) error {
	// get upgrade action
	marker, err := LoadMarker(paths.Data())
	if err != nil {
		return err
	}
	if marker == nil {
		return nil
	}

	if marker.Acked {
		return nil
	}

	// Action can be nil if the upgrade was called locally.
	// Should handle gracefully
	// https://github.com/elastic/elastic-agent/issues/1788
	if marker.Action != nil {
		if err := u.AckAction(ctx, acker, marker.Action); err != nil {
			return err
		}
	}

	marker.Acked = true

	return SaveMarker(paths.Data(), marker, false)
}

func (u *Upgrader) AckAction(ctx context.Context, acker acker.Acker, action fleetapi.Action) error {
	if acker == nil {
		return nil
	}

	if err := acker.Ack(ctx, action); err != nil {
		return err
	}

	if err := acker.Commit(ctx); err != nil {
		return err
	}

	return nil
}

func (u *Upgrader) MarkerWatcher() MarkerWatcher {
	return u.markerWatcher
}

func extractAgentVersion(metadata packageMetadata, upgradeVersion string) agentVersion {
	newVersion := agentVersion{}
	if metadata.manifest != nil {
		packageDesc := metadata.manifest.Package
		newVersion.version = packageDesc.Version
		newVersion.snapshot = packageDesc.Snapshot
	} else {
		// extract version info from the version string (we can ignore parsing errors as it would have never passed the download step)
		parsedVersion, _ := agtversion.ParseVersion(upgradeVersion)
		newVersion.version, newVersion.snapshot = parsedVersion.ExtractSnapshotFromVersionString()
	}
	newVersion.hash = metadata.hash
	return newVersion
}

func isSameVersion(log *logger.Logger, current agentVersion, newVersion agentVersion) bool {
	log.Debugw("Comparing current and new agent version", "current_version", current, "new_version", newVersion)
	return current == newVersion
}

func rollbackInstall(ctx context.Context, log *logger.Logger, topDirPath, versionedHome, oldVersionedHome string, rollbackSource ttl.Source) error {
	oldAgentPath := paths.BinaryPath(filepath.Join(topDirPath, oldVersionedHome), AgentName)
	err := changeSymlink(log, topDirPath, filepath.Join(topDirPath, AgentName), oldAgentPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("rolling back install: restoring symlink to %q failed: %w", oldAgentPath, err)
	}

	newAgentInstallPath := filepath.Join(topDirPath, versionedHome)
	err = os.RemoveAll(newAgentInstallPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("rolling back install: removing new agent install at %q failed: %w", newAgentInstallPath, err)
	}

	err = rollbackSource.Set(nil)
	if err != nil {
		return fmt.Errorf("rolling back install: error clearing ttl markers: %w", err)
	}

	return nil
}

func copyActionStoreProvider(readFile readFileFunc, writeFile writeFileFunc) copyActionStoreFunc {
	return func(log *logger.Logger, newHome string) error {
		// copies legacy action_store.yml, state.yml and state.enc encrypted file if exists
		storePaths := []string{paths.AgentActionStoreFile(), paths.AgentStateStoreYmlFile(), paths.AgentStateStoreFile()}
		log.Infow("Copying action store", "new_home_path", newHome)

		for _, currentActionStorePath := range storePaths {
			newActionStorePath := filepath.Join(newHome, filepath.Base(currentActionStorePath))
			log.Infow("Copying action store path", "from", currentActionStorePath, "to", newActionStorePath)
			// using readfile instead of os.ReadFile for testability
			currentActionStore, err := readFile(currentActionStorePath)
			if os.IsNotExist(err) {
				// nothing to copy
				continue
			}
			if err != nil {
				return err
			}

			// using writeFile instead of os.WriteFile for testability
			if err := writeFile(newActionStorePath, currentActionStore, 0o600); err != nil {
				return fmt.Errorf("failed to write action store at %q: %w", newActionStorePath, err)
			}
		}

		return nil
	}
}

func copyRunDirectoryProvider(mkdirAll mkdirAllFunc, fileDirCopy fileDirCopyFunc) copyRunDirectoryFunc {
	return func(log *logger.Logger, oldRunPath, newRunPath string) error {
		log.Infow("Copying run directory", "new_run_path", newRunPath, "old_run_path", oldRunPath)

		if err := mkdirAll(newRunPath, runDirMod); err != nil {
			return fmt.Errorf("failed to create run directory: %w", err)
		}

		err := copyDir(log, oldRunPath, newRunPath, true, fileDirCopy)
		if os.IsNotExist(err) {
			// nothing to copy, operation ok
			log.Infow("Run directory not present", "old_run_path", oldRunPath)
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to copy %q to %q: %w", oldRunPath, newRunPath, err)
		}

		return nil
	}
}

// shutdownCallback returns a callback function to be executing during shutdown once all processes are closed.
// this goes through runtime directory of agent and copies all the state files created by processes to new versioned
// home directory with updated process name to match new version.
func shutdownCallback(l *logger.Logger, homePath, prevVersion, newVersion, newHome string) reexec.ShutdownCallbackFn {
	if release.Snapshot() {
		// SNAPSHOT is part of newVersion
		prevVersion += snapshotSuffix
	}

	return func() error {
		runtimeDir := filepath.Join(homePath, "run")
		l.Debugf("starting copy of run directories from %q to %q", homePath, newHome)
		processDirs, err := readProcessDirs(runtimeDir)
		if err != nil {
			return err
		}

		oldHome := homePath
		for _, processDir := range processDirs {
			relPath, _ := filepath.Rel(oldHome, processDir)

			newRelPath := strings.ReplaceAll(relPath, prevVersion, newVersion)
			newRelPath = strings.ReplaceAll(newRelPath, oldHome, newHome)
			newDir := filepath.Join(newHome, newRelPath)
			l.Debugf("copying %q -> %q", processDir, newDir)
			if err := copyDir(l, processDir, newDir, true, filecopy.Copy); err != nil {
				return err
			}
		}
		return nil
	}
}

func readProcessDirs(runtimeDir string) ([]string, error) {
	pipelines, err := readDirs(runtimeDir)
	if err != nil {
		return nil, err
	}

	processDirs := make([]string, 0)
	for _, p := range pipelines {
		dirs, err := readDirs(p)
		if err != nil {
			return nil, err
		}

		processDirs = append(processDirs, dirs...)
	}

	return processDirs, nil
}

// readDirs returns list of absolute paths to directories inside specified path.
func readDirs(dir string) ([]string, error) {
	dirEntries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}

	dirs := make([]string, 0, len(dirEntries))
	for _, de := range dirEntries {
		if !de.IsDir() {
			continue
		}

		dirs = append(dirs, filepath.Join(dir, de.Name()))
	}

	return dirs, nil
}

func copyDir(l *logger.Logger, from, to string, ignoreErrs bool, fileDirCopy fileDirCopyFunc) error {
	var onErr func(src, dst string, err error) error

	if ignoreErrs {
		onErr = func(src, dst string, err error) error {
			if err == nil {
				return nil
			}

			// ignore all errors, just log them
			l.Infof("ignoring error: failed to copy %q to %q: %s", src, dst, err.Error())
			return nil
		}
	}

	return fileDirCopy(from, to, filecopy.Options{
		OnSymlink: func(_ string) filecopy.SymlinkAction {
			return filecopy.Shallow
		},
		Sync:         true,
		OnError:      onErr,
		NumOfWorkers: install.CopyConcurrency,
	})
}

// IsInProgress checks if an Elastic Agent upgrade is already in progress. It
// returns true if so and false if not.
// `c client.Client` is expected to be a connected client.
func IsInProgress(c client.Client, watcherPIDsFetcher func() ([]int, error)) (bool, error) {
	// First we check if any Upgrade Watcher processes are running. If they are,
	// it means an upgrade is in progress. We check this before checking the Elastic
	// Agent's status because the Elastic Agent GRPC server may briefly be
	// unavailable during an upgrade and so the client connection might fail.
	watcherPIDs, err := watcherPIDsFetcher()
	if err != nil {
		return false, fmt.Errorf("failed to determine if upgrade watcher is running: %w", err)
	}
	if len(watcherPIDs) > 0 {
		return true, nil
	}

	// Next we check the Elastic Agent's status using the GRPC client.
	state, err := c.State(context.Background())
	if err != nil {
		return false, fmt.Errorf("failed to get agent state: %w", err)
	}

	return state.State == cproto.State_UPGRADING, nil
}

// isSameReleaseVersion will return true if upgradeVersion and currentVersion are equal using only release numbers and SNAPSHOT prerelease qualifiers.
// They are not equal if either are a SNAPSHOT, or if the semver numbers (including prerelease and build identifiers) differ.
func isSameReleaseVersion(log *logger.Logger, current agentVersion, upgradeVersion string) bool {
	if current.snapshot {
		return false
	}
	target, err := agtversion.ParseVersion(upgradeVersion)
	if err != nil {
		log.Warnw("Unable too parse version for released version comparison", upgradeVersion, err)
		return false
	}
	targetVersion, targetSnapshot := target.ExtractSnapshotFromVersionString()
	if targetSnapshot {
		return false
	}
	return current.version == targetVersion
}

// newAgentArtifact returns the artifact to upgrade to. The flavor always comes from this
// build, never from the upgrade request, so an installation of a dedicated flavor (such as
// edr) only upgrades to artifacts of that same flavor.
func newAgentArtifact(version *agtversion.ParsedSemVer) (artifact.Artifact, error) {
	return artifact.New(AgentName, release.Flavor(), release.FIPSDistribution(), version, runtime.GOOS, runtime.GOARCH)
}
