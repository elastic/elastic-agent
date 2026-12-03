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
mkdir -p artifacts/

# Download directly into artifacts/; Buildkite strips the "build/distributions/"
# prefix so files land at artifacts/<file>.
buildkite-agent artifact download "build/distributions/" artifacts/

echo "--- :package: Staged artifacts"
find artifacts/ -type f | sort

if ! find artifacts/ -maxdepth 1 -type f | head -1 | grep -q .; then
  echo "ERROR: no package files found in artifacts/" >&2
  exit 1
fi

chmod -R a+r artifacts/
