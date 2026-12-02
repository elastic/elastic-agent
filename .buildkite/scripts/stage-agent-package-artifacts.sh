#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store,
# stages them into artifacts/ for the dra-prep plugin, and dynamically uploads
# the dra-prep step so stack_version and dependencies are resolved at runtime.
set -euo pipefail

# DRA_WORKFLOW and DRA_VERSION may come from env (poller-triggered) or from
# Buildkite meta-data (manual builds via the input form). Fall back to meta-data.
if [[ -z "${DRA_WORKFLOW:-}" ]]; then
  DRA_WORKFLOW=$(buildkite-agent meta-data get DRA_WORKFLOW --default "")
fi
if [[ -z "${DRA_VERSION:-}" ]]; then
  DRA_VERSION=$(buildkite-agent meta-data get DRA_VERSION --default "")
fi

WORKFLOW="${DRA_WORKFLOW:?DRA_WORKFLOW is required (set via env or input form)}"
STACK_VERSION="${DRA_VERSION:?DRA_VERSION is required (set via env or input form)}"

echo "--- :compression: Downloading ${WORKFLOW} artifacts"
mkdir -p build/distributions/

buildkite-agent artifact download "build/distributions/**/*" . || true

if ! ls build/distributions/* 1>/dev/null 2>&1; then
  echo "ERROR: no artifacts found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

echo "--- :package: Staging ${WORKFLOW} artifacts"
mkdir -p artifacts/

# Copy all build artifacts into artifacts/ for the dra-prep plugin
cp -r build/distributions/. artifacts/

echo "Staged artifacts:"
find artifacts/ -type f | sort

# --- Dynamically upload dra-prep step ------------------------------------
# The dra-prep plugin parameters (stack_version, workflow, dependencies) are
# only fully known at runtime, so we generate the step here rather than
# embedding it in the static pipeline YAML.
#
# dependencies: records which dep builds went into this package so the manifest
# carries full provenance. Each entry is the dep's manifest_url from its latest
# pointer. Requires dra-prep v0.1.8+.

echo "--- :pipeline: Uploading dra-prep step for ${STACK_VERSION} / ${WORKFLOW}"

# Build dependencies list from MANIFEST_URL if set (poller-triggered builds).
# Each dep's manifest_url is embedded in the merged manifest under .projects.
DEPS_YAML=""
if [[ -n "${MANIFEST_URL:-}" ]]; then
  MANIFEST_JSON=$(curl -sf --retry 3 "${MANIFEST_URL}" 2>/dev/null || true)
  if [[ -n "${MANIFEST_JSON}" ]]; then
    # Use the top-level dep manifest URLs embedded by merge-dep-manifests.sh.
    # These are one URL per dep (not per project), matching what dractl records as
    # dependencies[].build_uri — which the poller reads for change detection.
    while IFS= read -r dep_url; do
      [[ -z "${dep_url}" || "${dep_url}" == "null" ]] && continue
      DEPS_YAML+="          - \"${dep_url}\""$'\n'
    done < <(echo "${MANIFEST_JSON}" | jq -r '.dep_manifests[]? // empty')
  fi
fi

DEPS_BLOCK=""
if [[ -n "${DEPS_YAML}" ]]; then
  DEPS_BLOCK="        dependencies:"$'\n'"${DEPS_YAML}"
fi

buildkite-agent pipeline upload <<PIPELINE_EOF
steps:
  - label: ":elastic-stack: DRA Prep elastic-agent-package / ${STACK_VERSION} / ${WORKFLOW}"
    key: dra-prep-upload
    command: "echo 'dra-prep plugin runs in post-command hook'"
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
${DEPS_BLOCK}PIPELINE_EOF
