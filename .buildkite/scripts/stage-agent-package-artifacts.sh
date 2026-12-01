#!/usr/bin/env bash
# Downloads built elastic-agent-package artifacts from Buildkite artifact store
# and stages them into artifacts/ for the dra-prep plugin.
set -euo pipefail

# When triggered manually via the input form, DRA_WORKFLOW and DRA_VERSION are
# set as Buildkite meta-data rather than env vars. Fall back to meta-data so
# manual builds work the same as poller-triggered ones.
if [[ -z "${DRA_WORKFLOW:-}" ]]; then
  DRA_WORKFLOW=$(buildkite-agent meta-data get DRA_WORKFLOW --default "")
fi
if [[ -z "${DRA_VERSION:-}" ]]; then
  DRA_VERSION=$(buildkite-agent meta-data get DRA_VERSION --default "")
fi

WORKFLOW="${DRA_WORKFLOW:?DRA_WORKFLOW is required (set via env or input form)}"

echo "--- :compression: Downloading ${WORKFLOW} artifacts"
mkdir -p build/distributions/

buildkite-agent artifact download "build/distributions/**/*" . || true

if ! ls build/distributions/* 1>/dev/null 2>&1; then
  echo "ERROR: no artifacts found in build/distributions/" >&2
  exit 1
fi

chmod -R a+r build/distributions/

echo "--- :package: Staging ${WORKFLOW} artifacts"
mkdir -p artifacts/

# Copy all build artifacts into artifacts/ for the dra-prep plugin
cp -r build/distributions/. artifacts/

echo "Staged artifacts:"
find artifacts/ -type f | sort
