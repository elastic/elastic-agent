// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package upgrade

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"syscall"

	"github.com/fsnotify/fsnotify"

	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
	"github.com/elastic/elastic-agent/version"
)

type MarkerWatcher interface {
	Watch() <-chan UpdateMarker
	Run(ctx context.Context) error
	Done() <-chan struct{}
	SetUpgradeStarted()
}

type MarkerFileWatcher struct {
	markerFilePath string
	logger         *logger.Logger
	updateCh       chan UpdateMarker
	doneCh         chan struct{}

	upgradeStarted atomic.Bool
	lastMarker     *UpdateMarker
}

func newMarkerFileWatcher(upgradeMarkerFilePath string, logger *logger.Logger) MarkerWatcher {
	logger = logger.Named("marker_file_watcher")

	return &MarkerFileWatcher{
		markerFilePath: upgradeMarkerFilePath,
		logger:         logger,
		updateCh:       make(chan UpdateMarker),
		doneCh:         make(chan struct{}),
	}
}

func (mfw *MarkerFileWatcher) Watch() <-chan UpdateMarker {
	return mfw.updateCh
}

func (mfw *MarkerFileWatcher) SetUpgradeStarted() {
	mfw.upgradeStarted.Store(true)
}

func (mfw *MarkerFileWatcher) Done() <-chan struct{} {
	return mfw.doneCh
}

func (mfw *MarkerFileWatcher) Run(ctx context.Context) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("failed to create upgrade marker watcher: %w", err)
	}

	// Watch the upgrade marker file's directory, not the file itself, so we
	// notice the file even if it's deleted and recreated.
	upgradeMarkerDirPath := filepath.Dir(mfw.markerFilePath)
	if err := watcher.Add(upgradeMarkerDirPath); err != nil {
		_ = watcher.Close()
		return markerDirWatchError(upgradeMarkerDirPath, err)
	}

	// Do an initial read from the upgrade marker file, in case the file
	// is already present before the watching starts.
	doInitialRead := make(chan struct{}, 1)
	doInitialRead <- struct{}{}

	// Handle watching
	go func() {
		defer close(mfw.doneCh)
		defer watcher.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case err, ok := <-watcher.Errors:
				if !ok { // Channel was closed (i.e. Watcher.Close() was called).
					mfw.logger.Debug("fsnotify.Watcher's error channel was closed")
					return
				}
				mfw.logger.Errorf("upgrade marker watch returned error: %s", err)
				continue
			case e, ok := <-watcher.Events:
				if !ok { // Channel was closed (i.e. Watcher.Close() was called).
					mfw.logger.Debug("fsnotify.Watcher's events channel was closed")
					return
				}

				if e.Name != mfw.markerFilePath {
					// Since we are watching the directory that will contain the upgrade
					// marker file, we could receive events here for changes to files other
					// than the upgrade marker. We ignore such events as we're only concerned
					// with changes to the upgrade marker.
					continue
				}

				switch {
				case e.Op&(fsnotify.Create|fsnotify.Write) != 0:
					// Upgrade marker file was created or updated; read its contents
					// and send them over the update channel.
					mfw.processMarker(ctx, version.GetAgentPackageVersion(), version.Commit())
				case e.Op&(fsnotify.Remove) != 0:
					// Upgrade marker file was removed.
					// - Upgrade could've been rolled back
					// - Upgrade could've been successful
					// If last known Upgrade Details state is not `UPG_ROLLBACK`, assume
					// upgrade was successful
					if mfw.lastMarker != nil && mfw.lastMarker.Details != nil && mfw.lastMarker.Details.State != details.StateRollback {
						mfw.lastMarker.Details = nil
						select {
						case mfw.updateCh <- *mfw.lastMarker:
						case <-ctx.Done():
							return
						}
					}
				}
			case <-doInitialRead:
				mfw.processMarker(ctx, version.GetAgentPackageVersion(), version.Commit())
			}
		}
	}()

	return nil
}

// markerDirWatchError wraps an error from setting the watch on the upgrade
// marker's directory. On Linux, inotify_add_watch fails with ENOSPC when the
// user's inotify watch limit is reached. ENOSPC stays out of the error chain,
// or the upgrade would report it as insufficient disk space.
func markerDirWatchError(dir string, err error) error {
	if errors.Is(err, syscall.ENOSPC) {
		return fmt.Errorf("failed to set watch on upgrade marker's directory [%s]: inotify watch limit reached, see fs.inotify.max_user_watches", dir)
	}
	return fmt.Errorf("failed to set watch on upgrade marker's directory [%s]: %w", dir, err)
}

func (mfw *MarkerFileWatcher) processMarker(ctx context.Context, currentVersion string, commit string) {
	marker, err := loadMarker(mfw.markerFilePath)
	if err != nil {
		mfw.logger.Error(err)
		return
	}

	// Nothing to do if marker is not (yet) present
	if marker == nil {
		return
	}

	// If the marker exists but the version of Agent we're running right
	// now is the same as the prevVersion recorded in the marker AND an upgrade
	// has not started, it means the upgrade was rolled back. Ideally, this UPG_ROLLBACK state would've
	// been recorded in the marker's upgrade details field but, in case it
	// isn't for some reason, we fallback to explicitly setting that state as
	// part of the upgrade details in the marker.
	if marker.PrevVersion == currentVersion && marker.PrevHash == commit && !mfw.upgradeStarted.Load() {
		// If there are no upgrade details in the marker or the state in the
		// details is not set for some reason, we assume the worst and
		// explicitly set the state to UPG_ROLLBACK
		if marker.Details == nil {
			marker.Details = details.NewDetails("unknown", details.StateRollback, marker.GetActionID())
		} else if marker.Details.State == "" {
			marker.Details.SetStateWithReason(details.StateRollback, details.ReasonWatchFailed)
		}
	}

	mfw.lastMarker = marker
	select {
	case mfw.updateCh <- *marker:
	case <-ctx.Done():
	}
}
