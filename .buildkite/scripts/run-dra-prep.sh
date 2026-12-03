#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store
# and stages them into artifacts/ for the dra-prep plugin to upload.
#
# This script runs as the command of the dynamically generated dra-prep-upload
# step (see stage-agent-package-artifacts.sh). The dra-prep plugin runs as a
# post-command hook on the same agent, so artifacts/ must be populated here.
set -euo pipefail

echo "--- :compression: Downloading artifacts"
mkdir -p build/distributions/

# Buildkite's ** on download requires at least one directory level, so
# build/distributions/**/* only fetches files inside subdirectories.
# Download top-level package files and report CSVs separately.
buildkite-agent artifact download "build/distributions/*" .
buildkite-agent artifact download "build/distributions/reports/*.csv" . || true

# Fail if no package files are present (reports/ existing is not enough).
if ! find build/distributions -maxdepth 1 -type f | head -1 | grep -q .; then
  echo "ERROR: no package files found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

echo "--- :package: Staging artifacts"
mkdir -p artifacts/
mv build/distributions/* artifacts/ 2>/dev/null || true
# move reports/ subdirectory if present
[ -d build/distributions/reports ] && mv build/distributions/reports artifacts/ || true

echo "Staged artifacts:"
find artifacts/ -type f | sort
