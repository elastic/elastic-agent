#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store
# and stages them into artifacts/ for the dra-prep plugin to upload.
#
# This script runs as the command of the dynamically generated dra-prep-upload
# step (see stage-agent-package-artifacts.sh). The dra-prep plugin runs as a
# post-command hook on the same agent, so artifacts/ must be populated here.
#
# Buildkite strips the matched prefix when downloading: artifacts stored as
# "build/distributions/<file>" and downloaded to "artifacts/" land at
# "artifacts/<file>" — no intermediate staging directory needed.
set -euo pipefail

echo "--- :compression: Downloading artifacts"

# Buildkite prefix-strips when pattern and destination share the same path:
# "build/distributions/" -> build/distributions/ finds all files flat.
# Using **/* only finds files in subdirectories; using artifacts/ as dest finds nothing.
buildkite-agent artifact download "build/distributions/" build/distributions/

echo "--- :package: Staged artifacts"
find build/distributions/ -type f | sort

if ! find build/distributions/ -maxdepth 1 -type f | head -1 | grep -q .; then
  echo "ERROR: no package files found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

# The dra-prep plugin looks for artifacts/. Symlink it to avoid copying ~15 GB.
ln -sfn "$(pwd)/build/distributions" artifacts
