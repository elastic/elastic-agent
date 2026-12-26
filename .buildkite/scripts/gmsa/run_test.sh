#!/usr/bin/env bash
#
# Tests run.sh against a fake gcloud, so nothing is created in GCP.
# Usage: .buildkite/scripts/gmsa/run_test.sh

set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

mkdir -p "${TMP}/bin"
cat > "${TMP}/bin/gcloud" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "${FAKE_LOG}"
case "$1 $2 $3" in
  "compute instances get-guest-attributes")
    case "$4" in
      gmsa-dc-*) echo "ready" ;;
      *) echo "${FAKE_MEMBER_STATUS}" ;;
    esac
    ;;
  "compute instances describe") echo "10.0.0.2" ;;
  "storage cp "*)
    args=("${@:3}")
    destination="${args[${#args[@]} - 1]}"
    if [[ "${destination}" == gs://* ]]; then
      for source in "${args[@]}"; do
        if [[ -f "${source}" ]]; then basename "${source}" >> "${FAKE_UPLOADS}"; fi
      done
    else
      if [[ -n "${FAKE_NO_OUTPUT:-}" ]]; then
        echo "ERROR: matched no objects" >&2
        exit 1
      fi
      echo "script output" > "${destination%/}/gmsa-test.log"
    fi
    ;;
esac
FAKE
chmod +x "${TMP}/bin/gcloud"

# Exported so that run.sh uses it instead of sleeping: it only moves the clock forward.
sleep() { SECONDS=$((SECONDS + $1)); }
export -f sleep

FAILURES=0

fail() {
  echo "  FAIL: $*"
  FAILURES=$((FAILURES + 1))
}

# Sets up an empty working directory with a copy of the scripts and the given zips.
setup() {
  local name="$1" zips="$2" i
  echo "${name}"
  CASE_DIR="${TMP}/${name// /-}"
  mkdir -p "${CASE_DIR}/scripts" "${CASE_DIR}/build/distributions"
  cp "${SOURCE_DIR}"/*.ps1 "${SOURCE_DIR}/run.sh" "${CASE_DIR}/scripts/" 2>/dev/null || true
  # A real packaging step also produces the core zip, which must not be picked up.
  echo core >"${CASE_DIR}/build/distributions/elastic-agent-core-1-windows-x86_64.zip"
  for ((i = 1; i <= zips; i++)); do
    echo zip > "${CASE_DIR}/build/distributions/elastic-agent-${i}-windows-x86_64.zip"
  done
  export FAKE_LOG="${CASE_DIR}/gcloud.log" FAKE_UPLOADS="${CASE_DIR}/uploads"
  export FAKE_MEMBER_STATUS="test ok"
  unset FAKE_NO_OUTPUT
  touch "${FAKE_LOG}" "${FAKE_UPLOADS}"
}

run() {
  STATUS=0
  (cd "${CASE_DIR}" && PATH="${TMP}/bin:${PATH}" bash scripts/run.sh) > "${CASE_DIR}/output" 2>&1 || STATUS=$?
}

expect_success() { [[ "${STATUS}" -eq 0 ]] || fail "expected exit 0, got ${STATUS}: $(tail -n 20 "${CASE_DIR}/output")"; }
expect_failure() { [[ "${STATUS}" -ne 0 ]] || fail "expected a non-zero exit"; }
expect_call() { grep -qE -- "$1" "${FAKE_LOG}" || fail "no gcloud call matching: $1"; }
expect_no_call() { ! grep -qE -- "$1" "${FAKE_LOG}" || fail "unexpected gcloud call matching: $1"; }
expect_upload() { grep -qxF -- "$1" "${FAKE_UPLOADS}" || fail "$1 was not uploaded"; }
expect_file() { [[ -f "${CASE_DIR}/$1" ]] || fail "missing $1"; }

expect_both_vms_deleted() {
  expect_call '^compute instances delete gmsa-dc-'
  expect_call '^compute instances delete gmsa-mb-'
}

setup "test ok" 1
run
expect_success
expect_upload elastic-agent.zip
expect_upload gmsa-test.ps1
expect_file build/gmsa-out/gmsa-test.log
expect_call '^compute instances create gmsa-dc-.* --no-service-account --no-scopes'
expect_call '^compute instances create gmsa-mb-.* --service-account gmsa-test-member@elastic-observability.iam.gserviceaccount.com --scopes storage-rw'
expect_both_vms_deleted

setup "script fails" 1
FAKE_MEMBER_STATUS="FAILED: exit 3"
run
expect_failure
expect_file build/gmsa-out/gmsa-test.log
expect_both_vms_deleted

setup "script never finishes" 1
FAKE_MEMBER_STATUS="gmsa ok"
run
expect_failure
expect_file build/gmsa-out/gmsa-test.log
expect_both_vms_deleted

setup "status is not exactly test ok" 1
FAKE_MEMBER_STATUS="test okay"
run
expect_failure
expect_both_vms_deleted

setup "passed without a log" 1
export FAKE_NO_OUTPUT=1
run
expect_failure
expect_both_vms_deleted

setup "no zip" 0
run
expect_failure
expect_no_call 'instances create'

setup "two zips" 2
run
expect_failure
expect_no_call 'instances create'

setup "prepare adds to the payload" 1
# shellcheck disable=SC2016
echo 'echo binary > "$1/extra.exe"' > "${CASE_DIR}/scripts/prepare.sh"
run
expect_success
expect_upload extra.exe

setup "prepare fails" 1
echo 'exit 1' > "${CASE_DIR}/scripts/prepare.sh"
run
expect_failure
expect_no_call 'instances create'

if [[ "${FAILURES}" -ne 0 ]]; then
  echo "${FAILURES} failure(s)"
  exit 1
fi
echo "All tests passed"
