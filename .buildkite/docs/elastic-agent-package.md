# `elastic-agent-package`

This pipeline builds full Elastic Agent packages for DRA workflows and publishes them via the `dra-prep` Buildkite plugin and the unified-release DRA processing pipeline.

## At a glance

| | |
| --- | --- |
| Platform | Buildkite |
| Source | [`pipeline.elastic-agent-package.yml`](../pipeline.elastic-agent-package.yml), registered as `elastic-agent-package` in [`catalog-info.yaml`](../../catalog-info.yaml) |
| Trigger | Poller pipeline (`elastic-agent-package-poller`) on dependency change, or manually via input form |

## Purpose

The pipeline packages agent binaries for x86_64 and ARM64 (FIPS and non-FIPS), stages them into `artifacts/` for `elastic/dra-prep`, and triggers `unified-release-dra-processing` to sign and publish them. A separate path supports the independent-agent-release staging pipeline.

## When it runs

- **Poller-triggered**: the `elastic-agent-package-poller` pipeline detects when any dependency (beats, apm-server, fleet-server, elastic-agent-core, etc.) has published a newer DRA artifact and triggers this pipeline with `DRA_WORKFLOW`, `DRA_VERSION`, and `MANIFEST_URL` set.
- **Manual**: triggered directly with the input form (`DRA_WORKFLOW`, `DRA_VERSION`, optional `MANIFEST_URL`).
- **IAR**: triggered by `independent-agent-release-staging` via `BUILDKITE_TRIGGERED_FROM_BUILD_PIPELINE_SLUG`.

## Execution flow

```mermaid
flowchart TD
  A[Build parameters / env] --> B[Package x86_64 / ARM64, FIPS / non-FIPS]
  B --> C{Triggered by IAR staging?}
  C -->|No| D[run-dra-prep.sh]
  D --> E[dra-prep plugin: upload to GCS with dep recording]
  E --> F[DRA processing trigger]
  C -->|Yes| G[Validate and expose artifacts through Buildkite API]
```

| Step | Runs when | Depends on | What it does |
| --- | --- | --- | --- |
| Build parameters | `DRA_WORKFLOW` or `DRA_VERSION` not set in env | — | Collects `MANIFEST_URL`, `DRA_WORKFLOW`, `DRA_VERSION`, `DRA_DRY_RUN` via input form. Values are written to Buildkite meta-data for downstream steps. |
| Package group | Every build | Build parameters | Runs [`package.sh`](../scripts/steps/package.sh) for x86_64/ARM64 with FIPS enabled/disabled; uploads `build/distributions/**/*`. |
| DRA Prep | Not triggered by `independent-agent-release-staging` | Package group | [`run-dra-prep.sh`](../scripts/run-dra-prep.sh) downloads artifacts, stages them into `artifacts/`, resolves `dep_manifests` from `MANIFEST_URL`, and exports `BUILDKITE_PLUGIN_DRA_PREP_DEPENDENCIES_N` env vars so the `elastic/dra-prep` plugin records them via `--dependency` flags when calling dractl. |
| DRA processing trigger | main or release branch, not dry-run | DRA Prep | Triggers `unified-release-dra-processing` to sign and publish artifacts. |
| IAR publish | Triggered by `independent-agent-release-staging` | Package group | Validates DRA collection in dry-run mode, uploads artifact paths, sets upstream job metadata when `TRIGGER_JOB_ID` is present. |

## Dependency manifest

If `MANIFEST_URL` is set, `package.sh` uses the merged dependency manifest as the source of truth for dep packages (beats, fleet-server, etc.). The merged manifest is produced by [`merge-dep-manifests.sh`](../scripts/merge-dep-manifests.sh), uploaded to GCS by the poller, and its URL passed as `MANIFEST_URL`. It includes a `dep_manifests` array (top-level manifest URL per dep) used by `dra-prep dependencies:` for provenance recording.

## Poller

The `elastic-agent-package-poller` pipeline (`catalog-info.yaml` schedules — currently only `main`; add a schedule per branch after backporting) polls each dependency's `latest/<branch>.json` hourly. It compares the dep's current `manifest_url` against `build_uri` entries in the last successful elastic-agent-package DRA manifest. On any change it merges manifests, uploads to GCS, and triggers this pipeline via `buildkite-agent pipeline upload` with an async trigger step.

## Inputs

| Variable | Source | Description |
| --- | --- | --- |
| `DRA_WORKFLOW` | env or meta-data | `snapshot` or `staging` |
| `DRA_VERSION` | env or meta-data | stack version (e.g. `9.6.0-SNAPSHOT`) |
| `MANIFEST_URL` | env or meta-data | GCS URL to merged dep manifest (optional on manual builds) |
| `DRA_DRY_RUN` | env or meta-data | `--dry-run` to skip actual publishing |

## Sources

- Pipeline: [`pipeline.elastic-agent-package.yml`](../pipeline.elastic-agent-package.yml)
- Poller pipeline: [`pipeline.elastic-agent-package-poller.yml`](../pipeline.elastic-agent-package-poller.yml)
- Poller script: [`poll-agent-package-deps.sh`](../scripts/poll-agent-package-deps.sh)
- Manifest merge: [`merge-dep-manifests.sh`](../scripts/merge-dep-manifests.sh)
- Artifact staging: [`run-dra-prep.sh`](../scripts/run-dra-prep.sh)
