# Run macOS unit tests

Runs the root and EDOT unit-test Mage targets on macOS for pull requests, release-branch pushes, and manual dispatches.

## At a glance

| | |
| --- | --- |
| Platform | GitHub Actions |
| Source | [`macos-unit-tests.yml`](../macos-unit-tests.yml) |
| Trigger | Pull request, push to a numbered release branch, or manual dispatch |

## Purpose

This workflow runs both unit-test targets on macOS with race detection and coverage enabled.

## When it runs

It runs on pull requests, pushes to `8.19` and numbered `9.x` release branches, and manual dispatch. The concurrency group is keyed by workflow and ref. New runs cancel in-progress runs on the same non-`main` ref.

## Execution flow

| Job or step | Runs when | Depends on | What it does |
| --- | --- | --- | --- |
| `unit-tests` | Every matching event | None | Runs `test:unit` and `test:unitEdot` on `macos-15-intel` and `xcode-27`. Checks out submodules and full Git history and installs make and Mage. Pull requests use restore-only caching. Release-branch pushes can also save a new entry after the tests pass. |

## Inputs, outputs, and access

| Item | Details |
| --- | --- |
| Inputs | Mage target from the matrix. |
| Permissions | `contents: read`. |
<<<<<<< HEAD
| Outputs | Test and coverage results; no artifact upload is declared. |
=======
| Outputs | Test results. |
>>>>>>> de2347d (Save macos build and lint cache only on release branches (#18342))

## Operational notes

The checkout comment identifies full Git history as necessary for `TestGetReleaseBranches`.

The workflow persists `GOCACHE` separately for each architecture, Go version, and test target. macOS lint can restore the root-module cache. After release-branch runs, list compressed archive sizes by ref and check overall repository usage.

```bash
gh cache list --repo elastic/elastic-agent --key go-build-macOS- --limit 100 --json key,ref,sizeInBytes
gh api repos/elastic/elastic-agent/actions/cache/usage
```

## Sources

- Workflow: [`macos-unit-tests.yml`](../macos-unit-tests.yml)
