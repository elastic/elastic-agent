# Merge shared Go build cache

Builds one shared Go build cache for the macOS CI jobs from `main` and the numbered `9.x` branches, and refreshes it daily.

## At a glance

| | |
| --- | --- |
| Platform | GitHub Actions |
| Source | [`go-cache-merge.yml`](../go-cache-merge.yml) |
| Trigger | Daily schedule, or manual dispatch |

## Purpose

Per-branch Go build caches are several GB each, and the 10 GB repository cache quota cannot hold one per branch, architecture, and test target. The Go build cache is content-addressed and `main`, `9.6`, `9.5`, and `9.4` overlap by roughly 85-90%, so one shared entry per architecture covers them. The cache is tracked in [observability-robots#5374](https://github.com/elastic/observability-robots/issues/5374).

## When it runs

It runs daily at 03:17 UTC and on manual dispatch. Manual dispatch is the way to rebuild the cache on demand. The job only runs on `main` of `elastic/elastic-agent`, because caches saved from other refs cannot be read by other branches. Runs are serialized through one concurrency group.

## Execution flow

| Job or step | Runs when | Depends on | What it does |
| --- | --- | --- | --- |
| `merge` | Every run | None | For `macos-15-intel` (X64) and `xcode-27` (ARM64), seeds `GOCACHE` from the previous merged entry, then builds `main`, `9.6`, `9.5`, and `9.4` into it. Each branch gets `go build` and race-instrumented `go test -race -run '^$'` builds for the root and EDOT modules, because the unit-test jobs run with the race detector. Saves the result with a key that includes the run id and attempt. |

## Inputs, outputs, and access

| Item | Details |
| --- | --- |
| Inputs | None. |
| Permissions | `contents: read`. |
| Outputs | One Actions cache entry per architecture, `go-build-<os>-<arch>-<go version>-test:unit-merged-<run id>-<attempt>`. |

## Operational notes

All branches built here must use the same Go version as `main`, which is read from `.go-version`. Otherwise their objects do not match the consumers' keys.

Restores pick the most recently created entry that matches the `test:unit-merged-` prefix. There is no prune step: GitHub evicts least recently used entries when the quota is exceeded. A failing build keeps going so that a partial cache is saved, but the job is marked failed.

`8.19` is excluded because its dependency graph has little overlap with the other branches. It keeps its own branch-scoped cache in [`macos-unit-tests`](macos-unit-tests.md).

## Sources

- Workflow: [`go-cache-merge.yml`](../go-cache-merge.yml)
- Consumers: [`macos-unit-tests.yml`](../macos-unit-tests.yml), [`golangci-lint.yml`](../golangci-lint.yml)
