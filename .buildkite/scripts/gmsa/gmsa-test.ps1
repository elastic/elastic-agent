# Runs on the domain-joined member server as SYSTEM once the gMSA is usable.
# Replace the checks below with the tests for https://github.com/elastic/elastic-agent/issues/18380.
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
