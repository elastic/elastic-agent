# Set error handling
$ErrorActionPreference = "Stop"

# Define a function to checkout and merge
function Checkout-Merge {
    param (
        [string]$targetBranch,
        [string]$prCommit,
        [string]$mergeBranch
    )

    if (-not $targetBranch) {
        Write-Host "No pull request target branch"
        exit 1
    }

    git fetch -v origin $targetBranch

    # Merge the target branch into the PR commit rather than the other way
    # around. The tree is the same, but Windows can't replace this script
    # while it runs, so checking out the target branch first fails whenever
    # the PR changes this file. This way it's only rewritten if the target
    # branch changed it too.
    git checkout -b $mergeBranch $prCommit
    Write-Host "New branch created: $(git rev-parse --abbrev-ref HEAD)"

    # Set author identity so it can be used for git merge
    git config user.name "github-merged-pr-post-checkout"
    git config user.email "auto-merge@buildkite"

    git merge --no-edit FETCH_HEAD

    if ($LASTEXITCODE -ne 0) {
        $mergeResult = $LASTEXITCODE
        Write-Host "Merge failed: $mergeResult"
        git merge --abort
        exit $mergeResult
    }

    # The merge moves the beats gitlink to the merged commit, but leaves the
    # submodule working tree at the PR's commit. Check it out at the merged
    # commit so the build uses the beats it would be merged with.
    if (Test-Path beats/.git) {
        git submodule update --init --recursive -- beats
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Updating the beats submodule failed: $LASTEXITCODE"
            exit $LASTEXITCODE
        }
    }
}

$pullRequest = $env:BUILDKITE_PULL_REQUEST

if ($pullRequest -eq "false") {
    Write-Host "Not a pull request, skipping"
    exit 0
}

$targetBranch = $env:BUILDKITE_PULL_REQUEST_BASE_BRANCH
$prCommit = $env:BUILDKITE_COMMIT
$prId = $env:BUILDKITE_PULL_REQUEST
$mergeBranch = "pr_merge_$prId"

Checkout-Merge $targetBranch $prCommit $mergeBranch

Write-Host "Commit information"
git --no-pager log --format=%B -n 1

Write-Host "Fixing CRLF in git checkout --"
git config core.autocrlf true

# Ensure Buildkite groups are rendered
Write-Host ""
