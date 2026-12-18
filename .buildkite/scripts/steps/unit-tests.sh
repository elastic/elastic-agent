#!/usr/bin/env bash
source .buildkite/scripts/common.sh
set +euo pipefail

GO_MODULE_DIR="${GO_MODULE_DIR:-.}"
case "${GO_MODULE_DIR}" in
  .)             MAGE_TARGET="test:unit";     TEST_NAME="unit" ;;
  internal/edot) MAGE_TARGET="test:unitEdot"; TEST_NAME="unit_edot" ;;
  *) echo "unsupported GO_MODULE_DIR: ${GO_MODULE_DIR}"; exit 1 ;;
esac
# NO_CGO=true runs the root module with CGO_ENABLED=0 (no race detector, which needs cgo).
if [ "${NO_CGO:-}" = "true" ]; then
  [ "${GO_MODULE_DIR}" = "." ] || { echo "NO_CGO only supports the root module"; exit 1; }
  MAGE_TARGET="test:unitNoCGO"; TEST_NAME="unit_nocgo"
  RACE_DETECTOR=false
else
  RACE_DETECTOR=true
fi
echo "--- Unit tests (${GO_MODULE_DIR}, ${MAGE_TARGET})"

RACE_DETECTOR="${RACE_DETECTOR}" TEST_COVERAGE=true mage "${MAGE_TARGET}"
TESTS_EXIT_STATUS=$?
echo "--- Prepare artifacts"
mv "build/TEST-go-${TEST_NAME}.xml" build/"TEST-${BUILDKITE_JOB_ID:go-unit}.xml"
exit $TESTS_EXIT_STATUS
