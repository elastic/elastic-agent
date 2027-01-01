#!/usr/bin/env bash
#
# Runs gmsa-test.ps1 on a domain-joined Windows Server with a working gMSA.
# https://github.com/elastic/elastic-agent/issues/18380
#
# Creates two throwaway Windows Server 2022 VMs in GCP, a domain controller and a
# member server. The member gets the agent package and the test script through a
# bucket, runs the test and uploads its output, which ends up in build/gmsa-out.
#
# The VMs configure themselves through startup scripts, which run again after each
# reboot, and report progress through guest attributes. This job only watches them,
# so no SSH, WinRM or external IPs are needed. Both VMs are deleted on exit.
#
# Instance and disk names must start with "gmsa-": the pipeline's IAM grant relies on it.

set -euo pipefail

PROJECT="${GCP_PROJECT:-elastic-observability}"
ZONE="${GCP_ZONE:-us-central1-a}"
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_DIR="${GMSA_PACKAGE_DIR:-build/distributions}"
BUCKET="${GMSA_BUCKET:-elastic-agent-gmsa-test}"
VM_SERVICE_ACCOUNT="${GMSA_VM_SERVICE_ACCOUNT:-gmsa-test-member@elastic-observability.iam.gserviceaccount.com}"
OUTPUT_DIR="build/gmsa-out"

# Windows truncates computer names to 15 characters, so keep these short.
RUN_ID="$(openssl rand -hex 3)"
DC_NAME="gmsa-dc-${RUN_ID}"
MEMBER_NAME="gmsa-mb-${RUN_ID}"
GCS_PREFIX="gs://${BUCKET}/${BUILDKITE_BUILD_ID:-manual}-${RUN_ID}"

shopt -s nullglob
# [0-9] skips elastic-agent-core-*, which the same packaging step produces.
ZIPS=("${PACKAGE_DIR}"/elastic-agent-[0-9]*windows-x86_64.zip)
shopt -u nullglob
if [[ "${#ZIPS[@]}" -ne 1 ]]; then
  echo "^^^ +++"
  echo "Expected one elastic-agent windows-x86_64.zip in ${PACKAGE_DIR}, found ${#ZIPS[@]}: ${ZIPS[*]}" >&2
  exit 1
fi

# Composite uploads need delete and bucket read rights that these identities don't have.
export CLOUDSDK_STORAGE_PARALLEL_COMPOSITE_UPLOAD_ENABLED=False

SECRETS_DIR="$(mktemp -d)"
PAYLOAD_DIR="$(mktemp -d)"
DC_CREATED=""
MEMBER_CREATED=""
# Passed to the VMs as instance metadata, so readable by anyone who can view instances
# in the project. They only unlock plain users in a lab domain that lives for one run.
printf '%sAa1!' "$(openssl rand -hex 16)" > "${SECRETS_DIR}/join-password"
printf '%sAa1!' "$(openssl rand -hex 16)" > "${SECRETS_DIR}/user-password"

# Deletes by name: the pipeline has no permission to list instances, which would expose
# every VM's metadata in this shared project.
delete_vm() {
  local name="$1" output
  # Deleting is synchronous and also removes the auto-delete boot disk.
  if output="$(gcloud compute instances delete "${name}" \
    --project "${PROJECT}" --zone "${ZONE}" --quiet 2>&1)"; then
    echo "Deleted ${name}"
  elif grep -q "was not found" <<<"${output}"; then
    echo "${name} does not exist, nothing to delete"
  else
    echo "^^^ +++"
    echo "${output}" >&2
    echo "Failed to delete ${name}: check project ${PROJECT}, max-run-duration is the fallback" >&2
    return 1
  fi
}

cleanup() {
  local status=$?
  trap - EXIT
  # A cancelled build signals again while we clean up; don't let that stop the deletes.
  trap '' INT TERM
  rm -rf "${SECRETS_DIR}" "${PAYLOAD_DIR}"
  echo "--- Deleting VMs"
  # In parallel, so both requests are sent within the cancel grace period.
  local pids=() pid
  if [[ -n "${MEMBER_CREATED}" ]]; then
    delete_vm "${MEMBER_NAME}" &
    pids+=($!)
  fi
  if [[ -n "${DC_CREATED}" ]]; then
    delete_vm "${DC_NAME}" &
    pids+=($!)
  fi
  for pid in "${pids[@]}"; do
    wait "${pid}" || status=1
  done
  exit "${status}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

create_vm() {
  local name="$1" machine_type="$2" script="$3" metadata="$4"
  shift 4
  gcloud compute instances create "${name}" \
    --project "${PROJECT}" --zone "${ZONE}" \
    --machine-type "${machine_type}" \
    --image-project windows-cloud --image-family windows-2022 \
    --boot-disk-size 60GB --boot-disk-type pd-balanced \
    --network-interface network=default,subnet=default,no-address \
    "$@" \
    --max-run-duration 150m --instance-termination-action DELETE \
    --labels division=engineering,org=obs,team=robots,project=elastic-agent-gmsa,ephemeral=true \
    --metadata "enable-guest-attributes=TRUE,${metadata}" \
    --metadata-from-file "windows-startup-script-ps1=${SCRIPTS_DIR}/${script},join-password=${SECRETS_DIR}/join-password,user-password=${SECRETS_DIR}/user-password"
}

serial_log() {
  echo "+++ Serial console of $1"
  gcloud compute instances get-serial-port-output "$1" --project "${PROJECT}" --zone "${ZONE}" 2>/dev/null |
    grep -E 'windows-startup-script|gmsa-status' | tail -n 60 || true
}

# Polls a VM's status until it matches, fails or times out.
wait_for_status() {
  local name="$1" expected="$2" minutes="$3"
  local status="" last="" start="${SECONDS}" errors
  errors="$(mktemp)"
  while [ $((SECONDS - start)) -lt $((minutes * 60)) ]; do
    status="$(gcloud compute instances get-guest-attributes "${name}" \
      --project "${PROJECT}" --zone "${ZONE}" \
      --query-path gmsa/status --format='value(value)' 2>"${errors}" || true)"
    if [ -n "${status}" ] && [ "${status}" != "${last}" ]; then
      echo "[+$((SECONDS / 60))m$((SECONDS % 60))s] ${name}: ${status}"
      last="${status}"
    fi
    case "${status}" in
      "${expected}")
        rm -f "${errors}"
        return 0
        ;;
      FAILED*) break ;;
    esac
    sleep 15
  done
  echo "+++ ${name} did not reach '${expected}' (last status: ${last:-none})"
  # "not found" is expected until the VM first reports; anything else explains the wait.
  if [ -s "${errors}" ]; then
    echo "Last polling error:"
    cat "${errors}" >&2
  fi
  rm -f "${errors}"
  serial_log "${name}"
  return 1
}

echo "--- Uploading the package and test script"
cp "${ZIPS[0]}" "${PAYLOAD_DIR}/elastic-agent.zip"
cp "${SCRIPTS_DIR}/gmsa-test.ps1" "${PAYLOAD_DIR}/"
if [[ -f "${SCRIPTS_DIR}/prepare.sh" ]]; then
  bash "${SCRIPTS_DIR}/prepare.sh" "${PAYLOAD_DIR}"
fi
gcloud storage cp --recursive "${PAYLOAD_DIR}"/* "${GCS_PREFIX}/in/"

echo "--- Creating domain controller ${DC_NAME}"
# Set before creating: a failed or interrupted create can still leave a VM behind.
DC_CREATED=1
create_vm "${DC_NAME}" e2-standard-4 dc-startup.ps1 "member-name=${MEMBER_NAME}" \
  --no-service-account --no-scopes
DC_IP="$(gcloud compute instances describe "${DC_NAME}" --project "${PROJECT}" --zone "${ZONE}" \
  --format='value(networkInterfaces[0].networkIP)')"

echo "--- Waiting for the domain and gMSA"
wait_for_status "${DC_NAME}" "ready" 25

echo "--- Creating member server ${MEMBER_NAME}"
MEMBER_CREATED=1
create_vm "${MEMBER_NAME}" e2-standard-2 member-startup.ps1 "dc-ip=${DC_IP},gcs-prefix=${GCS_PREFIX}" \
  --service-account "${VM_SERVICE_ACCOUNT}" --scopes storage-rw

echo "--- Waiting for the member to run gmsa-test.ps1"
result=0
if ! wait_for_status "${MEMBER_NAME}" "test ok" 80; then
  result=1
  serial_log "${DC_NAME}"
fi

# Downloaded whatever the result: the log explains a failure.
rm -rf "${OUTPUT_DIR}"
mkdir -p "${OUTPUT_DIR}"
if ! gcloud storage cp --recursive "${GCS_PREFIX}/out/*" "${OUTPUT_DIR}/"; then
  echo "Could not download the test output" >&2
fi
if [[ -f "${OUTPUT_DIR}/gmsa-test.log" ]]; then
  echo "+++ Output of gmsa-test.ps1"
  cat "${OUTPUT_DIR}/gmsa-test.log"
else
  # A pass without the log cannot be trusted.
  result=1
fi

if [[ "${result}" -ne 0 ]]; then
  echo "^^^ +++"
  echo "gMSA test failed" >&2
  exit 1
fi

echo "--- gMSA test passed"
