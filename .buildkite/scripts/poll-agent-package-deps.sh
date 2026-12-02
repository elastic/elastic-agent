#!/usr/bin/env bash
# Poller for elastic-agent-package DRA dependency changes.
#
# Runs on a schedule (once per branch per hour). Checks snapshot and staging
# workflows in a single build: snapshot always, staging only on release branches
# (x.y format). DRA_WORKFLOW can be set to restrict to one workflow (manual runs).
#
# Required env vars:
#   BUILDKITE_BRANCH      - release branch (e.g. "main", "9.6")
#   BUILDKITE_API_TOKEN   - Buildkite API token (read access, for in-flight check)
set -euo pipefail

BRANCH="${BUILDKITE_BRANCH:?BUILDKITE_BRANCH is required}"
# Dep teams publish latest pointers under "master.json" for their default branch.
DEP_BRANCH="${BRANCH}"
[[ "${BRANCH}" == "main" ]] && DEP_BRANCH="master"

BK_ORG="elastic"
BK_PIPELINE="elastic-agent-package"
PACKAGES_YML="dev-tools/packaging/packages.yml"

# Derive dep list from packages.yml projectName fields (the authoritative source).
# beats is a submodule dep not listed as a projectName, so it is added explicitly.
mapfile -t DEPS < <(
  { grep -E '^\s+projectName:' "${PACKAGES_YML}" | awk '{print $2}' | sort -u; echo "beats"; } | sort -u
)

# Determine workflows to poll. If DRA_WORKFLOW is set (manual run), restrict to it.
# Otherwise: snapshot always, staging on release branches (x.y format) only.
if [[ -n "${DRA_WORKFLOW:-}" ]]; then
  WORKFLOWS=("${DRA_WORKFLOW}")
else
  WORKFLOWS=("snapshot")
  if [[ "${BRANCH}" =~ ^[0-9]+\.[0-9]+$ ]]; then
    WORKFLOWS+=("staging")
  fi
fi

echo "--- :mag: Polling elastic-agent-package deps (branch=${BRANCH}, workflows=${WORKFLOWS[*]})"

for WORKFLOW in "${WORKFLOWS[@]}"; do
  case "${WORKFLOW}" in
    snapshot)
      ARTIFACT_HOST="https://artifacts-snapshot.elastic.co"
      GCS_BUCKET="elastic-artifacts-snapshot"
      ;;
    staging)
      ARTIFACT_HOST="https://artifacts-staging.elastic.co"
      GCS_BUCKET="elastic-artifacts-staging"
      ;;
    *) echo "ERROR: unknown workflow '${WORKFLOW}'" >&2; exit 1 ;;
  esac

  echo ""
  echo "=== Checking ${WORKFLOW} ==="

  # --- Step 1: Load last-triggered dep build IDs from poller state -----------

  declare -A LAST_DEP_BUILD_IDS

  # Read the poller state file from GCS — this records the dep build IDs used by
  # the last triggered build. GCS_BUCKET already differs between snapshot and
  # staging so the path is implicitly workflow-scoped.
  POLLER_STATE_GCS_PATH="${GCS_BUCKET}/elastic-agent-package/poller-state/${BRANCH}.json"
  POLLER_STATE=$(gsutil cat "gs://${POLLER_STATE_GCS_PATH}" 2>/dev/null || true)

  if [[ -n "${POLLER_STATE}" ]]; then
    echo "Last poller state loaded from gs://${POLLER_STATE_GCS_PATH}"
    for dep in "${DEPS[@]}"; do
      build_id=$(echo "${POLLER_STATE}" | jq -r --arg dep "${dep}" \
        '.dep_build_ids[$dep] // empty' 2>/dev/null || true)
      LAST_DEP_BUILD_IDS["${dep}"]="${build_id:-}"
    done
  else
    echo "No poller state at gs://${POLLER_STATE_GCS_PATH} — cold start, will trigger unconditionally."
  fi

  # --- Step 2: Check each dependency for newer versions ----------------------

  HAS_NEWER=false
  declare -A CURRENT_BUILD_IDS
  STACK_VERSION=""

  for dep in "${DEPS[@]}"; do
    latest_url="${ARTIFACT_HOST}/${dep}/latest/${DEP_BRANCH}.json"
    latest_json=$(curl -sf --retry 3 --retry-delay 5 "${latest_url}" 2>/dev/null || true)

    if [[ -z "${latest_json}" ]]; then
      echo "ERROR: no latest pointer for ${dep} on branch ${DEP_BRANCH}" >&2
      exit 1
    fi

    current_build_id=$(echo "${latest_json}" | jq -r '.build_id')
    CURRENT_BUILD_IDS["${dep}"]="${current_build_id}"
    last_build_id="${LAST_DEP_BUILD_IDS[${dep}]:-}"

    if [[ "${current_build_id}" != "${last_build_id}" ]]; then
      echo "  ${dep}: NEWER (was '${last_build_id}', now '${current_build_id}')"
      HAS_NEWER=true
    else
      echo "  ${dep}: up to date (${current_build_id})"
    fi

    # Grab version from elastic-agent-core while we have its latest pointer.
    # This avoids a second fetch later and ensures version matches the build IDs
    # used for change detection.
    if [[ "${dep}" == "elastic-agent-core" ]]; then
      STACK_VERSION=$(echo "${latest_json}" | jq -r '.version')
    fi
  done

  if [[ "${HAS_NEWER}" == "false" && -n "${POLLER_STATE}" ]]; then
    echo "All ${WORKFLOW} dependencies are up to date — skipping."
    unset LAST_DEP_BUILD_IDS CURRENT_BUILD_IDS
    declare -A LAST_DEP_BUILD_IDS CURRENT_BUILD_IDS
    continue
  fi

  if [[ -z "${STACK_VERSION}" ]]; then
    echo "ERROR: elastic-agent-core not in dep list, cannot determine stack version" >&2
    exit 1
  fi

  # --- Step 3: Check if a build is already running ---------------------------

  echo "--- :buildkite: Checking for in-flight ${WORKFLOW} builds on branch ${BRANCH}"

  # Filter by both branch and DRA_WORKFLOW so a running snapshot build does not
  # block the staging poll (and vice versa) even though they run in the same job.
  RUNNING=$(curl -sf --retry 3 \
    -H "Authorization: Bearer ${BUILDKITE_API_TOKEN}" \
    "https://api.buildkite.com/v2/organizations/${BK_ORG}/pipelines/${BK_PIPELINE}/builds?branch=${BRANCH}&state[]=running&state[]=scheduled&per_page=50" \
    | jq --arg wf "${WORKFLOW}" '[.[] | select(.env.DRA_WORKFLOW == $wf)] | length')

  if [[ "${RUNNING}" -gt 0 ]]; then
    echo "An elastic-agent-package ${WORKFLOW} build is already running on branch ${BRANCH} — skipping."
    unset LAST_DEP_BUILD_IDS CURRENT_BUILD_IDS
    declare -A LAST_DEP_BUILD_IDS CURRENT_BUILD_IDS
    continue
  fi

  # --- Step 4: Merge dependency manifests ------------------------------------

  echo "--- :compression: Merging ${WORKFLOW} dependency manifests"

  MERGED_MANIFEST_FILE=$(mktemp --suffix=.json)
  # shellcheck disable=SC2064
  trap "rm -f '${MERGED_MANIFEST_FILE}'" EXIT

  PACKAGES_YML="${PACKAGES_YML}" \
    .buildkite/scripts/merge-dep-manifests.sh "${WORKFLOW}" "${BRANCH}" "${MERGED_MANIFEST_FILE}"

  # --- Step 5: Upload merged manifest to GCS ---------------------------------

  TIMESTAMP=$(date -u +%Y%m%d%H%M%S)
  MERGED_MANIFEST_GCS_PATH="${GCS_BUCKET}/elastic-agent-package/poller-merged/${BRANCH}/${TIMESTAMP}/agent-artifacts-merged.json"
  # GCS buckets are fronted by elastic.co CDN domains that are in the packaging allowlist.
  # elastic-artifacts-snapshot → artifacts-snapshot.elastic.co
  # elastic-artifacts-staging  → artifacts-staging.elastic.co
  ARTIFACT_HOST_DOMAIN="${GCS_BUCKET/elastic-artifacts-/artifacts-}.elastic.co"
  MERGED_MANIFEST_URL="https://${ARTIFACT_HOST_DOMAIN}/elastic-agent-package/poller-merged/${BRANCH}/${TIMESTAMP}/agent-artifacts-merged.json"

  echo "--- :gcloud: Uploading merged manifest to gs://${MERGED_MANIFEST_GCS_PATH}"
  gcloud storage cp \
    --content-type=application/json \
    --cache-control="no-store, no-cache, max-age=0" \
    "${MERGED_MANIFEST_FILE}" \
    "gs://${MERGED_MANIFEST_GCS_PATH}"

  # --- Step 6: Trigger elastic-agent-package build ---------------------------

  echo "--- :pipeline: Triggering elastic-agent-package build"
  echo "  Branch:       ${BRANCH}"
  echo "  DRA_VERSION:  ${STACK_VERSION}"
  echo "  DRA_WORKFLOW: ${WORKFLOW}"
  echo "  MANIFEST_URL: ${MERGED_MANIFEST_URL}"

  # Use pipeline upload with an async trigger step — gives UI build linkage and
  # requires only read access on BUILDKITE_API_TOKEN (no write token needed).
  buildkite-agent pipeline upload <<PIPELINE_EOF
steps:
  - trigger: "${BK_PIPELINE}"
    label: ":elastic-stack: Triggering elastic-agent-package / ${STACK_VERSION} / ${WORKFLOW}"
    async: true
    build:
      branch: "${BRANCH}"
      message: "Poller-triggered: ${WORKFLOW} / ${STACK_VERSION}"
      env:
        DRA_WORKFLOW: "${WORKFLOW}"
        DRA_VERSION: "${STACK_VERSION}"
        MANIFEST_URL: "${MERGED_MANIFEST_URL}"
PIPELINE_EOF

  echo "Queued elastic-agent-package ${WORKFLOW} build on branch ${BRANCH}."

  # --- Step 7: Save poller state to GCS --------------------------------------
  # Record the dep build IDs used for this trigger so the next poll tick can
  # detect changes without re-reading the DRA manifest.

  echo "--- :gcloud: Saving poller state to gs://${POLLER_STATE_GCS_PATH}"
  DEP_IDS_JSON="{}"
  for dep in "${DEPS[@]}"; do
    bid="${CURRENT_BUILD_IDS[${dep}]:-}"
    DEP_IDS_JSON=$(echo "${DEP_IDS_JSON}" | jq --arg k "${dep}" --arg v "${bid}" '. + {($k): $v}')
  done
  jq -n --argjson ids "${DEP_IDS_JSON}" '{dep_build_ids: $ids}' \
    | gcloud storage cp \
        --content-type=application/json \
        --cache-control="no-store, no-cache, max-age=0" \
        - \
        "gs://${POLLER_STATE_GCS_PATH}"

  unset LAST_DEP_BUILD_IDS CURRENT_BUILD_IDS
  declare -A LAST_DEP_BUILD_IDS CURRENT_BUILD_IDS
done
