$ErrorActionPreference = "Stop"

Write-Host "-- Fixing CRLF in git checkout --"
git config core.autocrlf input
git rm --quiet --cached -r .
git reset --quiet --hard

$env:GOTMPDIR = "$env:BUILDKITE_BUILD_CHECKOUT_PATH\_gotmp"
New-Item -ItemType Directory -Force -Path $env:GOTMPDIR | Out-Null

$goModuleDir = if ($env:GO_MODULE_DIR) { $env:GO_MODULE_DIR } else { "." }
switch ($goModuleDir) {
  "."             { $mageTarget = "test:unit";     $testName = "unit" }
  "internal/edot" { $mageTarget = "test:unitEdot"; $testName = "unit_edot" }
  default { Write-Error "unsupported GO_MODULE_DIR: $goModuleDir"; exit 1 }
}
# NO_CGO=true runs the root module with CGO_ENABLED=0 (the race detector needs cgo, so it stays off).
$noCgo = $env:NO_CGO -eq "true"
if ($noCgo) {
  if ($goModuleDir -ne ".") { Write-Error "NO_CGO only supports the root module"; exit 1 }
  $mageTarget = "test:unitNoCGO"; $testName = "unit_nocgo"
}
Write-Host "--- Unit tests ($goModuleDir, $mageTarget)"

$env:TEST_COVERAGE = $true
# The race detector is disabled on:
#   - ARM64: the Go race detector is not supported on windows/arm64.
#   - Windows 11 amd64 (DISABLE_RACE_DETECTOR set by the pipeline step): running
#     the unit tests under -race reliably triggers a Go runtime GC-metadata
#     corruption crash that is specific to this platform. The tests are otherwise
#     healthy, so we keep them running without -race rather than skipping them.
#     See https://github.com/elastic/elastic-agent/issues/14248
if (-not $noCgo -and $env:PROCESSOR_ARCHITECTURE -ne "ARM64" -and $env:DISABLE_RACE_DETECTOR -ne "true") {
  $env:RACE_DETECTOR = $true
}
mage $mageTarget
$testsExitCode = $LASTEXITCODE
Write-Host "--- Prepare artifacts"
$buildkiteJobId = $env:BUILDKITE_JOB_ID
Move-Item -Path "build/TEST-go-$testName.xml" -Destination "build/TEST-$buildkiteJobId.xml"
if ($testsExitCode -ne 0) {
  exit 1
}
