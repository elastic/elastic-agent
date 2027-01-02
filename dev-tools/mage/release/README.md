# Elastic Agent Release Automation

Operator and developer guide for Elastic Agent release automation using mage.

Release managers should start with the root
[`RELEASE.md`](../../../RELEASE.md) (what runs when, what PRs are produced,
merge order). This file covers how to configure, run, and debug the mage
targets.

## Overview

This package provides release automation for Elastic Agent via mage. It is part
of the root Go module; configuration is loaded through
[`dev-tools/mage` Settings](../settings.go) (`ReleaseSettings`) alongside other
mage env settings. Root mage targets call package functions directly.

**Workflows supported:**
1. **Major/Minor Release (feature-freeze)** — Creates release branch + 2 grouped PRs (next-patch bumps belong to the patch workflow)
2. **Patch Release** — Opens one post-release version bump PR to `NEXT_RELEASE` (`NEW_VERSION`), including Helm/K8s manifests. Docs stay off this path

Release notes are handled separately via `.github/workflows/release-notes.yml`.

## Prerequisites

- **Go** — version in `.go-version`
- **Git**
- **Mage** — `go install github.com/magefile/mage@latest`
- **GitHub Token** — `repo` scope when not in `DRY_RUN`

## Quick Start

### Feature freeze (`runMajorMinor`) — 2 PRs

```bash
export NEXT_RELEASE="9.5.0"
export GITHUB_TOKEN="ghp_your_token_here"
export DRY_RUN=true

mage release:runMajorMinor
```

### Patch (`runPatch`) — 1 PR (bump to NEXT_RELEASE)

```bash
# NEXT_RELEASE is the version to land; release branch must be at previous patch
export NEXT_RELEASE="9.4.3"
export DRY_RUN=true

git fetch origin 9.4:9.4
mage release:runPatch
```

## Available Commands

```bash
mage release:runMajorMinor
mage release:runPatch
mage release:ensureIssueTracker
mage release:updateVersion 9.5.0
mage release:updateDocs 9.5.0
mage release:updatePatchDocs 9.4.1
mage release:updateMergify 9.5.0
mage -l | grep release
```

## Configuration

Release env vars are loaded in `LoadSettings()` into `Settings.Release`
(`ReleaseSettings` in `dev-tools/mage/release_settings.go`). `NEXT_RELEASE`
is optional for general mage targets; release workflows call `RequireRelease()`.

| Variable | Description | Example |
|----------|-------------|---------|
| `NEXT_RELEASE` | FF: version on base; patch: version to land | `9.5.0` |
| `GITHUB_TOKEN` | GitHub personal access token | `ghp_...` |
| `DRY_RUN` | Preview mode (no push/PR) | `true` |
| `BASE_BRANCH` | Base branch for mainline PRs | `main` |
| `RELEASE_BRANCH` | Optional; overrides the release branch inferred from `NEXT_RELEASE` | `9.5` |
| `PROJECT_OWNER` | GitHub repository owner | `elastic` |
| `PROJECT_REPO` | GitHub repository name | `elastic-agent` |
| `PROJECT_REVIEWERS` | Comma-separated reviewers | `elastic/elastic-agent-release` |

`LatestRelease` and `ReleaseBranch` are inferred from `NEXT_RELEASE`
(and GitHub releases for minor versions). `ReleaseBranch` can be overridden with
`RELEASE_BRANCH`; `LatestRelease` is not configurable via environment variables.

### Version file

Workflows read and update `version/version.go` (`const defaultBeatVersion = "…"`).
Feature freeze requires `NEXT_RELEASE` to match that file on `BASE_BRANCH`.
Patch releases require the release branch to be at the previous patch; `NEXT_RELEASE` is the version to land.

### EnsureIssueTracker

Creates or updates `[RELEASE <version>] Instructions & Checklist`, linking the
global tracker (https://github.com/elastic/ingest-dev/issues/8866) and Elastic
Agent PRs labeled `release` that mention the version.

```bash
export NEXT_RELEASE="9.4.1"
export GITHUB_TOKEN="ghp_your_token"
mage release:ensureIssueTracker
```

Also runs automatically (best-effort, non-blocking) at the end of `runMajorMinor`
and `runPatch`.

## DRY_RUN Mode

Executes file updates, branch creation, and validation locally. Skips push, PR
creation, and GitHub API calls (except validation that needs a token when not in
dry-run).

`DRY_RUN` does **not** exercise Buildkite reference clones or a real token push.
Before merging changes under `dev-tools/mage/release/`, run the ingest
**release smoke** (below).

## Buildkite ingest release smoke (pre-merge)

Pipeline: [observability-robots-ingest-release-smoke](https://buildkite.com/elastic/observability-robots-ingest-release-smoke)
on [`elastic/observability-robots`](https://github.com/elastic/observability-robots)
([tools/ingest-release-smoke](https://github.com/elastic/observability-robots/tree/main/tools/ingest-release-smoke)).

It clones this repo at a candidate SHA, seeds `release-smoke/base` on
`elastic/observability-robots` (never `main`), runs `mage release:runMajorMinor`
then `mage release:runPatch` with a Vault-minted `GITHUB_TOKEN`, then deletes
smoke branches/PRs/issues.

Create a build with:

```text
SOURCE_REPO=elastic-agent
SOURCE_SHA=<pr-head-sha>
```

Optional: `SOURCE_OWNER` (default `elastic`), `WORKFLOWS` (default
`major-minor,patch`).

Details: [ingest-release-smoke README](https://github.com/elastic/observability-robots/blob/main/tools/ingest-release-smoke/README.md).

Example failure that caught Bearer auth on git HTTPS (fixed to Basic
`x-access-token`):
[build 8](https://buildkite.com/elastic/observability-robots-ingest-release-smoke/builds/8).

## Testing

```bash
go test ./dev-tools/mage/ ./dev-tools/mage/release/ -count=1
```

## Package layout

| File | Purpose |
|------|---------|
| `../release_settings.go` | `ReleaseSettings` and env loading via `LoadSettings` |
| `config.go` | GitHub latest-release resolution and validation helpers |
| `release.go` | File updates (`UpdateVersion`, `UpdateDocs`, `ReadAgentVersion`, …) |
| `mergify.go` | `.mergify.yml` backport rule updates |
| `workflows.go` | Orchestration (`RunMajorMinorRelease`, `RunPatchRelease`) |
| `issue.go` | Release checklist issue tracker |
| `git.go` | Git operations (includes submodule sync for agent) |
| `github.go` | Pull request creation, label ensure, related-PR lookup |
