#!/usr/bin/env bash
# Generates and uploads the dra-prep pipeline step for elastic-agent-package.
#
# Artifact download and staging run as the generated step's command (run-dra-prep.sh)
# so the dra-prep plugin finds artifacts/ on the same agent. This mirrors the
# pattern used by upload_dra_staging.sh in elastic-agent-core.
#
# Also emits the DRA processing trigger in the same upload (depends_on: dra-prep-upload)
# so it only fires after the plugin has completed, not as soon as this step uploads.
set -euo pipefail

# DRA_WORKFLOW and DRA_VERSION may come from env (poller-triggered) or from
# Buildkite meta-data (manual builds via the input form).
if [[ -z "${DRA_WORKFLOW:-}" ]]; then
  DRA_WORKFLOW=$(buildkite-agent meta-data get DRA_WORKFLOW --default "")
fi
if [[ -z "${DRA_VERSION:-}" ]]; then
  DRA_VERSION=$(buildkite-agent meta-data get DRA_VERSION --default "")
fi
if [[ -z "${MANIFEST_URL:-}" ]]; then
  MANIFEST_URL=$(buildkite-agent meta-data get MANIFEST_URL --default "")
fi

WORKFLOW="${DRA_WORKFLOW:?DRA_WORKFLOW is required (set via env or input form)}"
STACK_VERSION="${DRA_VERSION:?DRA_VERSION is required (set via env or input form)}"

echo "--- :pipeline: Generating dra-prep step for ${STACK_VERSION} / ${WORKFLOW}"

# upload: false on dry-run so PR package checks don't write to the DRA bucket.
# This also gives a safe way to validate the generated manifest before go-live.
UPLOAD_FLAG="true"
[[ "${DRA_DRY_RUN:-}" == "--dry-run" ]] && UPLOAD_FLAG="false"

# Build dep entries in dractl's "<prefix>:<build_uri>" format.
# dractl's --dependency flag splits on the first ':'; a bare URL would make the
# prefix "https" and the second dep would fail with "conflicting dependency".
# dep_manifests in the merged manifest carries {prefix, build_uri} pairs produced
# by merge-dep-manifests.sh, which the poller also uses for change detection.
DEPS_LINES=""
if [[ -n "${MANIFEST_URL}" ]]; then
  MANIFEST_JSON=$(curl -sf --retry 3 "${MANIFEST_URL}" 2>/dev/null || true)
  if [[ -n "${MANIFEST_JSON}" ]]; then
    while IFS=$'\t' read -r prefix build_uri; do
      [[ -z "${prefix}" ]] && continue
      DEPS_LINES+="            - \"${prefix}:${build_uri}\""$'\n'
    done < <(echo "${MANIFEST_JSON}" | jq -r '.dep_manifests[]? | [.prefix, .build_uri] | @tsv')
  fi
fi

DEPS_BLOCK=""
if [[ -n "${DEPS_LINES}" ]]; then
  DEPS_BLOCK="          dependencies:"$'\n'"${DEPS_LINES}"
fi

# DRA processing trigger — only on main/release branches, never on dry-run.
# Emitting here (depends_on: dra-prep-upload) ensures the trigger only fires
# after the dra-prep plugin has uploaded to GCS, not when this generator step
# finishes. Stack version and workflow are resolved bash values here, so the
# trigger label and env are correct on manual builds too.
TRIGGER_STEP=""
BRANCH="${BUILDKITE_BRANCH:-}"
if [[ "${DRA_DRY_RUN:-}" != "--dry-run" ]] && \
   { [[ "${BRANCH}" == "main" ]] || [[ "${BRANCH}" =~ ^[0-9]+\.[0-9]+$ ]]; }; then
  TRIGGER_STEP="
  - label: \":pipeline: DRA processing for elastic-agent-package / ${STACK_VERSION} / ${WORKFLOW}\"
    trigger: \"unified-release-dra-processing\"
    depends_on: dra-prep-upload
    if: build.pull_request.id == null
    build:
      env:
        DRA_PRODUCT_ID: \"elastic-agent-package\"
        DRA_STACK_VERSION: \"${STACK_VERSION}\"
        DRA_WORKFLOW: \"${WORKFLOW}\""
fi

# Write the pipeline YAML to a temp file. The dra-prep step's command is
# run-dra-prep.sh which downloads and stages artifacts on the same agent so
# the dra-prep plugin finds artifacts/ populated when it runs.
PIPELINE_FILE=$(mktemp /tmp/dra-prep-pipeline-XXXXXX.yaml)
trap 'rm -f "${PIPELINE_FILE}"' EXIT

cat > "${PIPELINE_FILE}" <<PIPELINE_EOF
steps:
  - label: ":elastic-stack: DRA Prep elastic-agent-package / ${STACK_VERSION} / ${WORKFLOW}"
    key: dra-prep-upload
    command: ".buildkite/scripts/run-dra-prep.sh"
    agents:
      image: "docker.elastic.co/release-eng/wolfi-build-essential-release-eng:latest"
      cpu: "2"
      memory: "4Gi"
      ephemeralStorage: "20Gi"
    env:
      DRA_PROJECT_ID: "elastic-agent-package"
    plugins:
      - elastic/oblt-google-auth#v1.3.5:
          lifetime: 10800
          project-id: "elastic-observability-ci"
          project-number: "911195782929"
      - elastic/dra-prep#v0.1.8:
          product_id: "elastic-agent-package"
          stack_version: "${STACK_VERSION}"
          workflow: "${WORKFLOW}"
          upload: "${UPLOAD_FLAG}"
PIPELINE_EOF

# Append deps block and trigger step (each can be empty string safely).
printf '%s' "${DEPS_BLOCK}" >> "${PIPELINE_FILE}"
printf '%s\n' "${TRIGGER_STEP}" >> "${PIPELINE_FILE}"

buildkite-agent pipeline upload "${PIPELINE_FILE}"
