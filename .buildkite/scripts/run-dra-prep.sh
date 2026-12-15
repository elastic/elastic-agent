#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store
# and stages them into artifacts/ for the dra-prep plugin to upload.
#
# "build/distributions/*" with dest "." preserves the full artifact path so
# files land at ./build/distributions/<file>. The trailing-slash form
# ("build/distributions/") finds nothing in Buildkite's artifact store.
# Reports CSVs live one level deeper; download them separately with dest "."
# so they land at ./build/distributions/reports/<file> (no double-prefix).
#
# Plugin env vars (BUILDKITE_PLUGIN_DRA_PREP_STACK_VERSION, _WORKFLOW,
# _DEPENDENCIES_N, _UPLOAD) are exported by the pre-command hook, which is
# sourced by Buildkite and therefore persists env changes to the plugin's
# post-command hook. Exports from this command script (a subprocess) would not.
set -euo pipefail

echo "--- :compression: Downloading artifacts"
mkdir -p build/distributions/

buildkite-agent artifact download "build/distributions/*" .
buildkite-agent artifact download "build/distributions/reports/*.csv" . || true

echo "--- :package: Staged artifacts"
find build/distributions/ -type f | sort

if ! find build/distributions/ -maxdepth 1 -type f -print -quit | grep -q .; then
  echo "ERROR: no package files found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

# Hard-link build/distributions/ into artifacts/ for the dra-prep plugin.
# Hard links use zero extra disk space (same inode) and avoid symlink issues.
mkdir -p artifacts/
cp -rl build/distributions/. artifacts/
