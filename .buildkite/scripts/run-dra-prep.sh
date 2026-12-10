#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store
# and stages them into artifacts/ for the dra-prep plugin to upload.
#
# "build/distributions/*" with dest "." preserves the full artifact path so
# files land at ./build/distributions/<file>. The trailing-slash form
# ("build/distributions/") finds nothing in Buildkite's artifact store.
# Reports CSVs live one level deeper; download them separately with dest "."
# so they land at ./build/distributions/reports/<file> (no double-prefix).
set -euo pipefail

# --- Resolve DRA_VERSION and DRA_WORKFLOW from meta-data for manual builds ---
# When triggered by the poller, DRA_VERSION and DRA_WORKFLOW are set in the
# build env. When triggered manually via the input form, they are written to
# Buildkite meta-data (key DRA_VERSION / DRA_WORKFLOW) but not to env. The
# dra-prep plugin YAML uses ${DRA_VERSION}/${DRA_WORKFLOW} which Buildkite
# interpolates from env at upload time — empty when from an input form. We
# export the values here so the plugin's post-command hook picks them up.
if [[ -z "${DRA_VERSION:-}" ]]; then
  DRA_VERSION=$(buildkite-agent meta-data get DRA_VERSION --default "")
fi
if [[ -z "${DRA_WORKFLOW:-}" ]]; then
  DRA_WORKFLOW=$(buildkite-agent meta-data get DRA_WORKFLOW --default "")
fi
export BUILDKITE_PLUGIN_DRA_PREP_STACK_VERSION="${DRA_VERSION}"
export BUILDKITE_PLUGIN_DRA_PREP_WORKFLOW="${DRA_WORKFLOW}"

# --- Dry-run gate: skip GCS upload when DRA_DRY_RUN is set ----------------
# Buildkite YAML only supports :- and : operators, not :+, so we cannot use
# ${DRA_DRY_RUN:+false} in YAML. Set the plugin env var from the script instead.
if [[ -n "${DRA_DRY_RUN:-}" ]]; then
  export BUILDKITE_PLUGIN_DRA_PREP_UPLOAD=false
fi

echo "--- :compression: Downloading artifacts"
mkdir -p build/distributions/

buildkite-agent artifact download "build/distributions/*" .
buildkite-agent artifact download "build/distributions/reports/*.csv" . || true

echo "--- :package: Staged artifacts"
find build/distributions/ -type f | sort

if ! find build/distributions/ -maxdepth 1 -type f | head -1 | grep -q .; then
  echo "ERROR: no package files found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

# Hard-link build/distributions/ into artifacts/ for the dra-prep plugin.
# Hard links use zero extra disk space (same inode) and avoid symlink issues.
mkdir -p artifacts/
cp -rl build/distributions/. artifacts/

# --- Wire dep_manifests from the merged MANIFEST_URL into the plugin --------
# The poller uploads a merged manifest (MANIFEST_URL) containing dep_manifests:
# [{prefix, build_uri}] — the per-dep manifest URLs that went into this build.
# The dra-prep plugin reads BUILDKITE_PLUGIN_DRA_PREP_DEPENDENCIES_N env vars
# and passes each as --dependency prefix:build_uri to dractl, which records them
# in the generated manifest. The poller reads those entries back on the next tick
# to detect which deps changed, so without them it falls back to cold-start
# (triggers every hour regardless of whether deps have actually changed).
if [[ -n "${MANIFEST_URL:-}" ]]; then
  echo "--- :link: Extracting dep_manifests from merged manifest"
  manifest_json=$(curl -sf --retry 3 --retry-delay 5 "${MANIFEST_URL}" || true)
  if [[ -n "${manifest_json}" ]]; then
    i=0
    while IFS=$'\t' read -r prefix build_uri; do
      [[ -n "${prefix}" ]] || continue
      export "BUILDKITE_PLUGIN_DRA_PREP_DEPENDENCIES_${i}=${prefix}:${build_uri}"
      echo "  dep[${i}]: ${prefix} → ${build_uri}"
      i=$((i + 1))
    done < <(echo "${manifest_json}" | jq -r '.dep_manifests[]? | [.prefix, .build_uri] | @tsv')
    echo "Registered ${i} dependency manifest(s)."
  else
    echo "WARNING: could not fetch merged manifest from ${MANIFEST_URL} — deps not recorded" >&2
  fi
fi
