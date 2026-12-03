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

buildkite-agent artifact download "build/distributions/*" .
buildkite-agent artifact download "build/distributions/reports/*.csv" . || true

echo "--- :mag: Post-download layout"
echo "build/distributions/ top-level:"
ls -la build/distributions/ 2>/dev/null || echo "(empty or missing)"
echo "Working dir top-level:"
ls -la . | head -20

echo "--- :package: Staging artifacts"
mkdir -p artifacts/

# Move everything from build/distributions/ into artifacts/.
# Using find+mv rather than glob mv to handle empty dirs safely.
find build/distributions/ -maxdepth 1 -type f -exec mv {} artifacts/ \;
[ -d build/distributions/reports ] && mv build/distributions/reports artifacts/ || true

# Fail if nothing was staged.
if ! find artifacts/ -maxdepth 1 -type f | head -1 | grep -q .; then
  echo "ERROR: no package files found in artifacts/ after staging" >&2
  echo "build/ layout:"
  find build/ -type f | sort
  exit 1
fi

chmod -R a+r artifacts/

echo "Staged artifacts:"
find artifacts/ -type f | sort
