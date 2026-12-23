#!/usr/bin/env bash
#
# Puts the gMSA integration tests in the payload for gmsa-test.ps1.
# build/gmsa/integration.tar comes from the gmsa-test-binary step, see build-test-binary.sh.

set -euo pipefail

cp build/gmsa/integration.tar "$1/"
