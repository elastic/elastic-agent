#!/usr/bin/env bash

GROUP_NAME=$1
TEST_SUDO=$2

# Set default TEST_PACKAGE if not already defined in env or argument
: "${TEST_PACKAGE:="github.com/elastic/elastic-agent/testing/integration"}"

if [ -z "$GROUP_NAME" ]; then
  echo "Error: Specify the group name: sudo-integration-tests.sh [group_name]" >&2
  exit 1
fi

if [ -z "$TEST_SUDO" ]; then
  echo "Error: Specify the test sudo: sudo-integration-tests.sh [group_name] [test_sudo]" >&2
  exit 1
fi

# On macOS (Orka) the toolchain is installed for the build user and sudo keeps HOME/PATH, so there is
# nothing to re-initialize and no /opt/buildkite-agent layout.
if [ "$TEST_SUDO" == "true" ] && [ "$(uname -s)" != "Darwin" ]; then
  echo "Re-initializing ASDF. The user is changed to root..."
  export ASDF_DATA_DIR="/opt/buildkite-agent/.asdf"
  export PATH="$ASDF_DATA_DIR/bin:$ASDF_DATA_DIR/shims:$PATH"
  source /opt/buildkite-agent/hooks/pre-command
  source .buildkite/hooks/pre-command || echo "No pre-command hook found"
fi

# shellcheck source=.buildkite/scripts/retry.sh
source "$(dirname "$0")/retry.sh"

# Make sure that all tools are installed
if [ "$(uname -s)" != "Darwin" ]; then
  retry 3 asdf install
fi

if [ "${FIPS:-false}" == "true" ]; then
  echo "~~~FIPS: Checking msft-go is installed"
  go version
  # microsoft/go 1.27 rejects GOEXPERIMENT=systemcrypto, so look for its marker file instead.
  if [ -f "$(go env GOROOT)/MICROSOFT_REVISION" ]; then
    echo "microsoft/go revision $(cat "$(go env GOROOT)/MICROSOFT_REVISION")"
  else
    echo "WARNING: the Go toolchain is not microsoft/go"
  fi
fi

echo "~~~ Running integration tests as $USER"

retry 3 make install-gotestsum

if [[ -z "${AGENT_VERSION:-}" ]]; then
  if [[ -f "${WORKSPACE}/.package-version" ]]; then
    AGENT_VERSION="$(jq -r '.version' .package-version)"
    echo "~~~ Agent version: ${AGENT_VERSION} (from .package-version)"
  else
    AGENT_VERSION=$(grep "const defaultBeatVersion =" version/version.go | cut -d\" -f2)
    AGENT_VERSION="${AGENT_VERSION}-SNAPSHOT"
    echo "~~~ Agent version: ${AGENT_VERSION} (from version/version.go)"
  fi

  export AGENT_VERSION
else
  echo "~~~ Agent version: ${AGENT_VERSION} (specified by env var)"
fi

os_data=$(uname -spr | tr ' ' '_')
root_suffix=""
if [ "$TEST_SUDO" == "true" ]; then
  root_suffix="_sudo"
fi
fully_qualified_group_name="${GROUP_NAME}${root_suffix}_${os_data}"
outputXML="build/${fully_qualified_group_name}.integration.xml"
outputJSON="build/${fully_qualified_group_name}.integration.out.json"

echo "~~~ Integration tests: ${GROUP_NAME}"
# -test.timeout=2h0m0s is set because some tests normally take up to 45 minutes.
# This 2-hour timeout provides enough room for future, potentially longer tests,
# while still enforcing a reasonable upper limit on total execution time.
# See: https://pkg.go.dev/cmd/go#hdr-Testing_flags

GOTEST_ARGS=(-tags integration -test.shuffle on -test.timeout 2h0m0s)
if [[ "${BUILDKITE_PULL_REQUEST:="false"}" != "false" ]]; then
  GOTEST_ARGS+=(-test.short)
fi
# Optional regexp of tests to skip (go test -skip), e.g. known failures of a platform
if [[ -n "${GOTEST_SKIP:-}" ]]; then
  GOTEST_ARGS+=(-test.skip "${GOTEST_SKIP}")
fi
GOTEST_ARGS+=("${TEST_PACKAGE}" -v -args "-integration.groups=${GROUP_NAME}" "-integration.sudo=${TEST_SUDO}" "-integration.fips=${FIPS:-false}")
set +e
AGENT_VERSION="${AGENT_VERSION}" SNAPSHOT=true \
  gotestsum --no-color -f standard-quiet --junitfile-hide-skipped-tests --junitfile "${outputXML}" --jsonfile "${outputJSON}" -- "${GOTEST_ARGS[@]}"
TESTS_EXIT_STATUS=$?
set -e

if [[ $TESTS_EXIT_STATUS -ne 0 ]]; then
   echo "^^^ +++"
   echo "Integration tests failed"
fi

if [ -f "$outputXML" ]; then
  retry 3 go install github.com/kitproj/junit2html@latest
  junit2html < "$outputXML" > build/TEST-report.html
else
    echo "Cannot generate HTML test report: $outputXML not found"
fi

exit $TESTS_EXIT_STATUS
