# Run macOS unit tests

Runs the root and EDOT unit-test Mage targets on macOS for pull requests, pushes to `main` and numbered release branches, and manual dispatches.

## At a glance

| | |
| --- | --- |
| Platform | GitHub Actions |
| Source | [`macos-unit-tests.yml`](../macos-unit-tests.yml) |
| Trigger | Pull request, push to `main` or a numbered release branch, or manual dispatch |

## Purpose

This workflow runs both unit-test targets on macOS with race detection enabled. Coverage is not collected, because nothing consumes the coverage profile.

## When it runs

It runs on pull requests, pushes to `main`, `8.19`, and numbered `9.x` release branches, and manual dispatch. The concurrency group is keyed by workflow and ref. New runs cancel in-progress runs on the same non-`main` ref.

## Execution flow

| Job or step | Runs when | Depends on | What it does |
| --- | --- | --- | --- |
| `unit-tests` | Every matching event | None | Runs `test:unit` and `test:unitEdot` on `macos-15-intel` and `xcode-27`. Checks out submodules and full Git history and installs make and Mage. Every run restores the Go build cache and none saves it, except pushes to `8.19`, which save their own entry after the tests pass. The shared cache for `main` and the numbered `9.x` branches is built by [`go-cache-merge`](go-cache-merge.md). |

## Inputs, outputs, and access

| Item | Details |
| --- | --- |
| Inputs | Mage target from the matrix. |
| Permissions | `contents: read`. |
| Outputs | Test results. |

## Operational notes

The checkout comment identifies full Git history as necessary for `TestGetReleaseBranches`.

`main` and the numbered `9.x` branches restore the shared merged `GOCACHE` built daily by `go-cache-merge`, through the `test:unit-merged-` prefix, for both test targets. `8.19` has little dependency overlap with them, so it keeps a branch-scoped cache per architecture, Go version, and test target. macOS lint restores the same shared cache through the `test:unit-` prefix. To check cache sizes and overall repository usage:

```bash
gh cache list --repo elastic/elastic-agent --key go-build-macOS- --limit 100 --json key,ref,sizeInBytes
gh api repos/elastic/elastic-agent/actions/cache/usage
```

## Sources

- Workflow: [`macos-unit-tests.yml`](../macos-unit-tests.yml)
