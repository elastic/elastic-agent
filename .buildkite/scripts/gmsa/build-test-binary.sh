#!/usr/bin/env bash
#
# Builds what gmsa-test.ps1 needs to run the gMSA integration tests on the member server:
# the Windows test binary and the files it reads at run time, packed in one tar file.
# Runs in its own step because compiling the integration tests takes a large machine.

set -euo pipefail

source .buildkite/scripts/common.sh

OUT_DIR="build/gmsa"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

GOOS=windows GOARCH=amd64 go test -c -tags integration -o "${WORK_DIR}/ess.test.exe" ./testing/integration/ess/
cp -r testing/integration/testdata "${WORK_DIR}/testdata"
# The test binary looks for the repository root at the path it was built in.
pwd > "${WORK_DIR}/repo-root.txt"

mkdir -p "${OUT_DIR}"
tar -C "${WORK_DIR}" -cf "${OUT_DIR}/integration.tar" ess.test.exe testdata repo-root.txt
