#!/usr/bin/env bash
# Poller for elastic-agent-package DRA dependency changes.
#
# Runs on a schedule (once per branch per hour). Checks snapshot and staging
# workflows in a single build: snapshot always, staging only on release branches
# (x.y format). DRA_WORKFLOW can be set to restrict to one workflow (manual runs).
#
# Required env vars:
#   BUILDKITE_BRANCH      - release branch (e.g. "main", "9.6")
#   BUILDKITE_API_TOKEN   - Buildkite API token (read access; used for in-flight check)
# Optional:
#   DRA_WORKFLOW          - restrict to one workflow; defaults to all applicable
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

TEMP_FILES=()
trap 'rm -f "${TEMP_FILES[@]}"' EXIT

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

  # --- Step 1: Load last dep manifest URLs from elastic-agent-package manifest --
  # Read what dep manifest URLs went into the last successful elastic-agent-package
  # build. The manifest is published to the artifact host by DRA processing after
  # a successful build, so it only moves when a build fully succeeds — a failed
  # build leaves the manifest unchanged, and the next poll tick retries automatically.
  # Cold start (no manifest yet) triggers unconditionally.

  declare -A LAST_DEP_MANIFEST_URLS

  # Fetch a URL, treating 404 as "not found" (empty string) but failing on
  # any other error (5xx, network). Only 404 should mean cold start.
  fetch_or_empty() {
    local url="${1}"
    local body http_code
    body=$(curl -s --retry 3 --retry-delay 5 -w '\n%{http_code}' "${url}" 2>/dev/null)
    http_code=$(printf '%s' "${body}" | tail -1)
    body=$(printf '%s' "${body}" | head -n -1)
    if [[ "${http_code}" == "404" ]]; then
      echo ""
    elif [[ "${http_code}" =~ ^2 ]]; then
      echo "${body}"
    else
      echo "ERROR: HTTP ${http_code} fetching ${url}" >&2
      exit 1
    fi
  }

  pkg_latest_url="${ARTIFACT_HOST}/elastic-agent-package/latest/${BRANCH}.json"
  pkg_latest=$(fetch_or_empty "${pkg_latest_url}")

  if [[ -n "${pkg_latest}" ]]; then
    pkg_manifest_url=$(echo "${pkg_latest}" | jq -r '.manifest_url // empty')
    if [[ -z "${pkg_manifest_url}" ]]; then
      echo "ERROR: no manifest_url in elastic-agent-package latest pointer" >&2
      exit 1
    fi
    pkg_manifest=$(fetch_or_empty "${pkg_manifest_url}")
    if [[ -z "${pkg_manifest}" ]]; then
      echo "ERROR: elastic-agent-package manifest not found at ${pkg_manifest_url}" >&2
      exit 1
    fi
    echo "Last elastic-agent-package manifest: ${pkg_manifest_url}"
    # Build a map of dep name → manifest URL from the recorded dependencies.
    # dractl writes dependencies as [{prefix: <dep-name>, build_uri: <manifest-url>}].
    while IFS=$'\t' read -r prefix build_uri; do
      [[ -n "${prefix}" ]] && LAST_DEP_MANIFEST_URLS["${prefix}"]="${build_uri}"
    done < <(echo "${pkg_manifest}" | jq -r \
      '.projects["elastic-agent-package"].dependencies[]? | [.prefix, .build_uri] | @tsv')
    if [[ ${#LAST_DEP_MANIFEST_URLS[@]} -eq 0 ]]; then
      echo "No dependencies in last elastic-agent-package manifest — cold start."
    fi
  else
    echo "No elastic-agent-package ${WORKFLOW} manifest at ${pkg_latest_url} — cold start, will trigger unconditionally."
  fi

  # --- Step 2: Check each dependency for newer versions ----------------------

  HAS_NEWER=false
  STACK_VERSION=""

  for dep in "${DEPS[@]}"; do
    latest_url="${ARTIFACT_HOST}/${dep}/latest/${DEP_BRANCH}.json"
    latest_json=$(curl -sf --retry 3 --retry-delay 5 "${latest_url}" 2>/dev/null || true)

    if [[ -z "${latest_json}" ]]; then
      echo "ERROR: no latest pointer for ${dep} on branch ${DEP_BRANCH}" >&2
      exit 1
    fi

    current_manifest_url=$(echo "${latest_json}" | jq -r '.manifest_url')
    last_manifest_url="${LAST_DEP_MANIFEST_URLS[${dep}]:-}"

    if [[ "${current_manifest_url}" != "${last_manifest_url}" ]]; then
      echo "  ${dep}: NEWER (was '${last_manifest_url}', now '${current_manifest_url}')"
      HAS_NEWER=true
    else
      echo "  ${dep}: up to date (${current_manifest_url})"
    fi

    # Grab version from elastic-agent-core while we have its latest pointer.
    if [[ "${dep}" == "elastic-agent-core" ]]; then
      STACK_VERSION=$(echo "${latest_json}" | jq -r '.version')
    fi
  done

  if [[ "${HAS_NEWER}" == "false" && ${#LAST_DEP_MANIFEST_URLS[@]} -gt 0 ]]; then
    echo "All ${WORKFLOW} dependencies are up to date — skipping."
    unset LAST_DEP_MANIFEST_URLS
    declare -A LAST_DEP_MANIFEST_URLS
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
    "https://api.buildkite.com/v2/organizations/${BK_ORG}/pipelines/${BK_PIPELINE}/builds?branch=${BRANCH}&state[]=running&state[]=scheduled&state[]=failing&per_page=50" \
    | jq --arg wf "${WORKFLOW}" '[.[] | select(.env.DRA_WORKFLOW == $wf)] | length')

  if [[ "${RUNNING}" -gt 0 ]]; then
    echo "An elastic-agent-package ${WORKFLOW} build is already running on branch ${BRANCH} — skipping."
    unset LAST_DEP_MANIFEST_URLS
    declare -A LAST_DEP_MANIFEST_URLS
    continue
  fi

  # --- Step 4: Merge dependency manifests ------------------------------------

  echo "--- :compression: Merging ${WORKFLOW} dependency manifests"

  MERGED_MANIFEST_FILE=$(mktemp /tmp/merged-manifest-XXXXXX)
  TEMP_FILES+=("${MERGED_MANIFEST_FILE}")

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
  # No state save needed — the elastic-agent-package DRA manifest (updated by
  # DRA processing after a successful build) is the source of truth. The next
  # poll tick will read it and compare against current dep manifest URLs.

  unset LAST_DEP_MANIFEST_URLS
  declare -A LAST_DEP_MANIFEST_URLS
done
