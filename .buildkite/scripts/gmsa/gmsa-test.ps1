# Runs on the domain-joined member server as SYSTEM once the gMSA is usable.
# Checks the gMSA, then runs the gMSA integration tests of testing/integration/ess, see
# https://github.com/elastic/elastic-agent/issues/18380
# See README.md for the parameters. Exit non-zero or throw to fail the build.
param(
    [string]$AgentDir,
    [string]$PayloadDir,
    [string]$OutputDir,
    [string]$GmsaName,
    [string]$DeniedGmsaName,
    [string]$DomainUser,
    [string]$DomainPassword
)

$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory
$account = $GmsaName.Split("\")[-1].TrimEnd("$")
if (-not (Test-ADServiceAccount -Identity $account)) { throw "Test-ADServiceAccount returned False for $GmsaName" }
Write-Host "gMSA $GmsaName is usable on $env:COMPUTERNAME"

& "$AgentDir\elastic-agent.exe" version --binary-only
if ($LASTEXITCODE -ne 0) { throw "elastic-agent version failed with exit code $LASTEXITCODE" }

# The tests fetch the package like they do in the other integration tests: a zip named after
# the version, with its checksum, in AGENT_BUILD_DIR. The version is in the folder name.
$packageName = (Get-Item $AgentDir).Name
if ($packageName -notmatch '^elastic-agent-(.+)-windows-x86_64$') { throw "Unexpected package folder name $packageName" }
$agentVersion = $Matches[1]

$workDir = "C:\gmsa-integration"
$distDir = "$workDir\dist"
$testDir = "$workDir\test"
$runDir = "$workDir\run"
New-Item -ItemType Directory -Force -Path $distDir, $testDir, "$runDir\testing\integration" | Out-Null

Copy-Item "$PayloadDir\elastic-agent.zip" "$distDir\$packageName.zip"
$hash = (Get-FileHash "$distDir\$packageName.zip" -Algorithm SHA512).Hash.ToLower()
Set-Content -Path "$distDir\$packageName.zip.sha512" -Value "$hash  $packageName.zip" -Encoding Ascii

tar.exe -xf "$PayloadDir\integration.tar" -C $testDir
if ($LASTEXITCODE -ne 0) { throw "unpacking integration.tar failed with exit code $LASTEXITCODE" }
# The tests read testing\integration\testdata relative to the working directory.
Copy-Item -Recurse "$testDir\testdata" "$runDir\testing\integration\testdata"

# The test binary looks for the repository root, the folder with a go.mod, at the path it was built in.
# That path does not exist here, so an empty go.mod is put there. The tests also keep a package cache next to it.
$builtIn = (Get-Content "$testDir\repo-root.txt" -Raw).Trim()
$stubRoot = "C:" + $builtIn.Replace("/", "\")
New-Item -ItemType Directory -Force -Path $stubRoot | Out-Null
Set-Content -Path "$stubRoot\go.mod" -Value "module stub" -Encoding Ascii

$env:AGENT_BUILD_DIR = $distDir
$env:AGENT_VERSION = $agentVersion
$env:TEST_GMSA_ACCOUNT = $GmsaName
$env:TEST_GMSA_DENIED_ACCOUNT = $DeniedGmsaName
$env:TEST_DOMAIN_ACCOUNT = $DomainUser
$env:TEST_DOMAIN_ACCOUNT_PASSWORD = $DomainPassword

$tests = "TestInstallAsGMSA|TestInstallAsGMSAHostMayNotRetrieve|TestInstallWithDomainAccountPassword|TestSwitchBetweenGMSAAndOtherUsers"
$testLog = "$OutputDir\integration-tests.log"
Push-Location $runDir
try {
    & "$testDir\ess.test.exe" "-test.run=^($tests)$" "-test.v" "-test.timeout=20m" 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $testLog
    $testExitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
if ($testExitCode -ne 0) { throw "integration tests failed with exit code $testExitCode" }
# A test that skips itself passes, and here every account is set, so a skip means the tests did not run.
if (Select-String -Path $testLog -Pattern '^\s*--- SKIP' -Quiet) { throw "an integration test was skipped" }
