#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store
# and stages them into artifacts/ for the dra-prep plugin to upload.
#
# Buildkite prefix-strips when pattern and destination share the same path:
# "build/distributions/" -> build/distributions/ finds all files flat in the dir.
# Using **/* only finds files in subdirectories; using a different dest finds nothing.
set -euo pipefail

echo "--- :compression: Downloading artifacts"
mkdir -p build/distributions/ build/distributions/reports/

# "build/distributions/*" with dest "." preserves the full artifact path so
# files land at ./build/distributions/<file>. The trailing-slash form
# ("build/distributions/") finds nothing in Buildkite's artifact store.
buildkite-agent artifact download "build/distributions/*" .
buildkite-agent artifact download "build/distributions/reports/*.csv" build/distributions/reports/ || true

echo "--- :package: Staged artifacts"
find build/distributions/ -type f | sort

if ! find build/distributions/ -maxdepth 1 -type f | head -1 | grep -q .; then
  echo "ERROR: no package files found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

# The dra-prep plugin looks for artifacts/. Symlink to avoid copying ~15 GB.
ln -sfn "$(pwd)/build/distributions" artifacts
