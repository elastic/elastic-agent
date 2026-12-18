# Run golangci-lint

Runs golangci-lint across three operating systems and two build-tag sets for Go changes.

## At a glance

| | |
| --- | --- |
| Platform | GitHub Actions |
| Source | [`golangci-lint.yml`](../golangci-lint.yml) |
| Trigger | Push to supported branches or pull request with matching paths |

## Purpose

The workflow lints changed Go-related code. The two tag sets cover the default build and selected custom build constraints.

## When it runs

Pushes to `main`, `8.19`, and numbered `9.x` release branches and pull requests run when Go files, module files, lint configuration/version, or this workflow changes. Ubuntu, macOS, and Windows run the `default` and `define` build-tag sets on all matching events.

## Execution flow

| Job or step | Runs when | Depends on | What it does |
| --- | --- | --- | --- |
| `golangci` | Each OS/tag-set matrix entry | None | Checks out submodules, installs Go, and runs the pinned golangci-lint action with whole-file linting and a 60-minute timeout (90 minutes on macOS). |

## Inputs, outputs, and access

| Item | Details |
| --- | --- |
| Inputs | Go toolchain from `.go-version`; linter version from `.golangci-lint-version`; matrix build tags. |
| Permissions | `contents: read`, `pull-requests: read`. |
| Outputs | Lint annotations; the action is configured to show only new issues on pull requests. |

## Operational notes

The workflow notes that a third `local` build-tag variant is intentionally not included in the matrix.

Push jobs on `main` and numbered release branches can save the golangci-lint cache after lint succeeds. Only pull-request jobs restore the golangci-lint cache, using entries from their base branch or the default branch.

On macOS, lint also attempts to restore `GOCACHE` from the shared Go build cache that [`go-cache-merge`](go-cache-merge.md) builds daily for the same architecture and Go version, or from an `8.19` unit-test entry. This cache is independent of the linter cache. Linux and Windows unit tests run in Buildkite, so these GitHub Actions lint jobs have no corresponding Go build cache producer.

## Sources

- Workflow: [`golangci-lint.yml`](../golangci-lint.yml)
- Linter configuration: [`../../../.golangci.yml`](../../../.golangci.yml)
- Linter version: [`../../../.golangci-lint-version`](../../../.golangci-lint-version)
