#!/usr/bin/env bash
# Fetches the latest DRA manifest for each dependent product and merges them
# into a single manifest JSON that elastic-agent-package's packaging code can
# consume via MANIFEST_URL (same format as the release-manager merged manifest).
#
# Usage:
#   merge-dep-manifests.sh <workflow> <branch> <output-file>
#
# Arguments:
#   workflow    - "snapshot" or "staging"
#   branch      - release branch (e.g. "main", "9.6")
#   output-file - path to write the merged manifest JSON
#
# The merged manifest is a JSON object with a top-level "projects" map,
# where each key is a product name and the value contains the product's
# packages inlined. The packaging code (manifest.go DownloadComponents)
# only downloads a single manifest and looks up packages inline — it does
# NOT follow external_artifacts_manifest_url.
set -euo pipefail

WORKFLOW="${1:?workflow argument required (snapshot|staging)}"
BRANCH="${2:?branch argument required}"
OUTPUT_FILE="${3:?output-file argument required}"
# Dep teams publish latest pointers under "master.json" for their default branch.
DEP_BRANCH="${BRANCH}"
[[ "${BRANCH}" == "main" ]] && DEP_BRANCH="master"

PACKAGES_YML="${PACKAGES_YML:-dev-tools/packaging/packages.yml}"

case "${WORKFLOW}" in
  snapshot) ARTIFACT_HOST="https://artifacts-snapshot.elastic.co" ;;
  staging)  ARTIFACT_HOST="https://artifacts-staging.elastic.co" ;;
  *) echo "ERROR: unknown workflow '${WORKFLOW}', expected snapshot or staging" >&2; exit 1 ;;
esac

# Derive dep list from packages.yml projectName fields (the authoritative source).
# beats is a submodule dep not listed as a projectName, so it is added explicitly.
IFS=$'\n' read -r -d '' -a DEPS < <(
  { grep -E '^\s+projectName:' "${PACKAGES_YML}" | awk '{print $2}' | sort -u; echo "beats"; } | sort -u
  printf '\0'
)

echo "--- :package: Merging DRA manifests for branch=${BRANCH} workflow=${WORKFLOW}"
echo "Dependencies: ${DEPS[*]}"

PROJECTS_JSON="{}"
STACK_VERSION=""
# Dep manifest entries in dractl's {prefix, build_uri} format. Written into the
# merged manifest so the pre-command hook can export them as
# BUILDKITE_PLUGIN_DRA_PREP_DEPENDENCIES_N env vars (as "<prefix>:<build_uri>")
# and so the poller can compare them against elastic-agent-package's
# dependencies[].build_uri for change detection.
DEP_MANIFESTS_JSON="[]"

for dep in "${DEPS[@]}"; do
  latest_url="${ARTIFACT_HOST}/${dep}/latest/${DEP_BRANCH}.json"
  echo "Fetching latest pointer for ${dep}: ${latest_url}"

  latest_json=$(curl -sf --retry 5 --retry-delay 5 --retry-all-errors "${latest_url}") || {
    echo "ERROR: failed to fetch latest pointer for ${dep} from ${latest_url}" >&2
    exit 1
  }

  manifest_url=$(echo "${latest_json}" | jq -r '.manifest_url')
  if [[ -z "${manifest_url}" || "${manifest_url}" == "null" ]]; then
    echo "ERROR: no manifest_url in latest pointer for ${dep}" >&2
    exit 1
  fi

  version=$(echo "${latest_json}" | jq -r '.version')

  echo "  ${dep}: version=${version} manifest=${manifest_url}"
  # Use elastic-agent-core as the authoritative version source (matches the poller).
  [[ "${dep}" == "elastic-agent-core" ]] && STACK_VERSION="${version}"

  # Record the dep entry in dractl's {prefix, build_uri} format.
  DEP_MANIFESTS_JSON=$(echo "${DEP_MANIFESTS_JSON}" | jq \
    --arg prefix "${dep}" --arg uri "${manifest_url}" \
    '. + [{prefix: $prefix, build_uri: $uri}]')

  # Fetch the dep's full manifest and inline its projects.
  # The packaging code (manifest.go DownloadComponents) only downloads the single
  # merged manifest and looks up packages inline in projects[spec.ProjectName].
  # It does NOT follow external_artifacts_manifest_url — packages must be inlined.
  echo "  Fetching manifest for ${dep}: ${manifest_url}"
  dep_manifest=$(curl -sf --retry 5 --retry-delay 5 --retry-all-errors "${manifest_url}") || {
    echo "ERROR: failed to fetch manifest for ${dep} from ${manifest_url}" >&2
    exit 1
  }

  # Merge all projects from the dep manifest into PROJECTS_JSON.
  # This inlines packages for every project the dep publishes (e.g. beats publishes
  # beats, filebeat, metricbeat, etc.) so the packaging code can find them by name.
  dep_projects=$(echo "${dep_manifest}" | jq '.projects // {}')
  # Fail on project key collision — two deps publishing the same project name
  # would silently overwrite each other.
  collisions=$(echo "${PROJECTS_JSON}" | jq -r --argjson dp "${dep_projects}" \
    '($dp | keys[]) as $k | select(has($k)) | $k')
  if [[ -n "${collisions}" ]]; then
    echo "ERROR: project key collision merging ${dep}: ${collisions}" >&2
    exit 1
  fi
  PROJECTS_JSON=$(echo "${PROJECTS_JSON}" | jq --argjson dp "${dep_projects}" '. * $dp')
done

if [[ -z "${STACK_VERSION}" ]]; then
  echo "ERROR: elastic-agent-core not in dep list, cannot determine stack version" >&2
  exit 1
fi

# Write the merged manifest
jq -n \
  --argjson projects "${PROJECTS_JSON}" \
  --argjson dep_manifests "${DEP_MANIFESTS_JSON}" \
  --arg branch "${BRANCH}" \
  --arg workflow "${WORKFLOW}" \
  --arg version "${STACK_VERSION}" \
  '{
    version: $version,
    branch: $branch,
    workflow: $workflow,
    dep_manifests: $dep_manifests,
    projects: $projects
  }' > "${OUTPUT_FILE}"

echo "Merged manifest written to ${OUTPUT_FILE}"
cat "${OUTPUT_FILE}"
