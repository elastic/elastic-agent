#!/usr/bin/env bash

set -eo pipefail

# *******************************************************
# this script is used by schedule-type pipelines
# to automate triggering other pipelines (e.g. DRA) based
# on ci/branches.json
#
# See:
# https://elasticco.atlassian.net/browse/ENGPRD-318 /
# https://github.com/elastic/ingest-dev/issues/2664
# *******************************************************

ACTIVE_BRANCHES_URL="https://elastic-release-api.s3.us-west-2.amazonaws.com/public/active-branches.txt"
EXCLUDE_BRANCHES_ARRAY=()
BRANCHES=()

function parse_pipelines() {
  IFS="," read -ra PIPELINES <<< "$PIPELINES_TO_TRIGGER"
}

# converts the (optional) $EXCLUDE_BRANCHES env var, containing a comma separated branches string, to $EXCLUDE_BRANCHES_ARRAY
function exclude_branches_to_array() {
  if [[ ! -z "$EXCLUDE_BRANCHES" ]]; then
    IFS="," read -ra EXCLUDE_BRANCHES_ARRAY <<< "$EXCLUDE_BRANCHES"
  fi
}

function check_if_branch_in_exclude_array() {
  local branch=$1
  local _excl_br
  local ret_val="false"

  for _excl_br in "${EXCLUDE_BRANCHES_ARRAY[@]}"; do
    if [[ "$branch" == "$_excl_br" ]]; then
      ret_val="true"
      break
    fi
  done

  echo $ret_val
}

if [[ -z $PIPELINES_TO_TRIGGER ]]; then
    echo "^^^ +++"
    echo "Required environment variable [PIPELINES_TO_TRIGGER] is missing."
    echo "Exiting now."
    exit 1
fi

parse_pipelines
exclude_branches_to_array

set -u
set +e
# pull releaseable branches from $ACTIVE_BRANCHES_URL
readarray -t ELIGIBLE_BRANCHES < <(curl --retry-all-errors --retry 5 --retry-delay 5 -fsSL $ACTIVE_BRANCHES_URL)
if [[ $? -ne 0 ]]; then
  echo "There was an error downloading the branch list from [$ACTIVE_BRANCHES_URL]. Exiting."
  exit 1
fi
set -e

if [[ ${#EXCLUDE_BRANCHES_ARRAY[@]} -eq 0 ]]; then
  # no branch exclusions
  BRANCHES=("${ELIGIBLE_BRANCHES[@]}")
else
  # exclude any branches passed via optional $EXCLUDE_BRANCHES
  for _branch in "${ELIGIBLE_BRANCHES[@]}"; do
    res=$(check_if_branch_in_exclude_array $_branch)
    if [[ "$res" == "false" ]]; then
      BRANCHES+=("$_branch")
    fi
  done
fi


echo 'steps:' >pipeline_steps.yaml

# Optional BUILD_ENV_VARS: comma-separated KEY=VALUE pairs to pass into each
# triggered build's env block (e.g. "DRA_WORKFLOW=snapshot,FOO=bar").
BUILD_ENV_YAML=""
if [[ -n "${BUILD_ENV_VARS:-}" ]]; then
  BUILD_ENV_YAML="      env:"$'\n'
  IFS="," read -ra _ENV_PAIRS <<< "${BUILD_ENV_VARS}"
  for _pair in "${_ENV_PAIRS[@]}"; do
    _key="${_pair%%=*}"
    _val="${_pair#*=}"
    BUILD_ENV_YAML+="        ${_key}: \"${_val}\""$'\n'
  done
fi

for PIPELINE in "${PIPELINES[@]}"; do
  for BRANCH in "${BRANCHES[@]}"; do
      cat >>pipeline_steps.yaml <<EOF
  - trigger: $PIPELINE
    label: ":testexecute: Triggering ${PIPELINE} / ${BRANCH}"
    build:
      branch: "$BRANCH"
      message: ":testexecute: Scheduled build for ${BRANCH}"
EOF
      printf '%s' "${BUILD_ENV_YAML}" >> pipeline_steps.yaml
  done
done

echo "--- Printing generated steps"
cat pipeline_steps.yaml

echo "--- Uploading steps to buildkite"
cat pipeline_steps.yaml | buildkite-agent pipeline upload
