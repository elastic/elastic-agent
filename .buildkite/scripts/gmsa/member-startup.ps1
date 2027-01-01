# GCE startup script for the throwaway member server. It runs on every boot:
#   1. point DNS at the DC, join the domain, reboot
#   2. wait to be added to the gMSA group, reboot so the machine ticket includes it
#   3. install and test the gMSA
#   4. download the payload, run gmsa-test.ps1 once and upload its output
# Progress is reported through the "gmsa/status" guest attribute.

$ErrorActionPreference = "Stop"
$global:ProgressPreference = "SilentlyContinue"

$domainName = "elastic-agent.test"
$domainNetbiosName = "EAGMSA"
$gmsaName = "svc-eagmsa"
$gmsaGroup = "gMSA-ElasticAgent-Hosts"
$joinUser = "pipelinejoin"
$rebootedMarker = "C:\gmsa-group-reboot"

$workDir = "C:\gmsa-test"
$payloadDir = "$workDir\payload"
$agentRoot = "$workDir\agent"
$outDir = "$workDir\out"
$logFile = "$outDir\gmsa-test.log"
$resultFile = "$workDir\exit-code"
$wrapper = "$workDir\run-test.ps1"
$startedMarker = "C:\gmsa-test-started"
$testTimeoutMinutes = 30

# IP rather than metadata.google.internal: DNS is repointed at the DC below.
$metadataUrl = "http://169.254.169.254/computeMetadata/v1/instance"
$metadataHeaders = @{ "Metadata-Flavor" = "Google" }

function Get-Attribute($name) {
    Invoke-RestMethod -Headers $metadataHeaders -Uri "$metadataUrl/attributes/$name"
}

function Set-Status($status) {
    Write-Host "gmsa-status: $status"
    Invoke-RestMethod -Method Put -Headers $metadataHeaders -Uri "$metadataUrl/guest-attributes/gmsa/status" -Body $status | Out-Null
}

function Invoke-WithRetry($what, [scriptblock]$action) {
    for ($attempt = 1; ; $attempt++) {
        try {
            return & $action
        } catch {
            if ($attempt -ge 60) { throw "$what failed: $_" }
            Write-Host "$what not ready yet ($attempt): $_"
            Start-Sleep -Seconds 10
        }
    }
}

# gcloud comes with the GCE Windows images and uses the VM's service account.
function Copy-Gcs($source, $destination) {
    # gcloud reports progress on stderr, which must not be treated as a failure.
    $ErrorActionPreference = "Continue"
    # Composite uploads need delete rights, which this VM does not have.
    $env:CLOUDSDK_STORAGE_PARALLEL_COMPOSITE_UPLOAD_ENABLED = "False"
    & gcloud.cmd storage cp --recursive $source $destination
    if ($LASTEXITCODE -ne 0) { throw "gcloud storage cp $source $destination failed with exit code $LASTEXITCODE" }
}

# Runs the test script so that its exit code, a throw or a parse error all end up in
# $ResultFile. No file means the script did not get to the end, whatever the exit code.
$wrapperScript = @'
param($Script, $ResultFile, $AgentDir, $PayloadDir, $OutputDir, $GmsaName, $DeniedGmsaName, $DomainUser, $DomainPassword)
$ErrorActionPreference = "Stop"
$global:ProgressPreference = "SilentlyContinue"
$arguments = @{}
foreach ($key in $PSBoundParameters.Keys) {
    if ($key -ne "Script" -and $key -ne "ResultFile") { $arguments[$key] = $PSBoundParameters[$key] }
}
$global:LASTEXITCODE = 0
try {
    & $Script @arguments
    $code = $LASTEXITCODE
} catch {
    Write-Host ($_ | Out-String)
    Write-Host $_.ScriptStackTrace
    $code = 1
}
Set-Content -Path $ResultFile -Value $code
exit $code
'@

# Returns why the test failed, or nothing if it passed.
function Invoke-Test($agentDir) {
    Set-Content -Path $wrapper -Value $wrapperScript
    $arguments = [ordered]@{
        Script         = "$payloadDir\gmsa-test.ps1"
        ResultFile     = $resultFile
        AgentDir       = $agentDir
        PayloadDir     = $payloadDir
        OutputDir      = $outDir
        GmsaName       = "$domainNetbiosName\$gmsaName`$"
        DeniedGmsaName = "$domainNetbiosName\svc-eadenied`$"
        DomainUser     = "$domainNetbiosName\eaplainuser"
        DomainPassword = Get-Attribute "user-password"
    }
    $command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$wrapper`""
    foreach ($key in $arguments.Keys) { $command += " -$key `"$($arguments[$key])`"" }

    $started = Get-Date
    # cmd interleaves stdout and stderr into one log without PowerShell turning stderr into errors.
    $process = Start-Process -FilePath "cmd.exe" -PassThru `
        -ArgumentList "/d /s /c `"$command > `"$logFile`" 2>&1`""
    if (-not $process.WaitForExit($testTimeoutMinutes * 60 * 1000)) {
        taskkill.exe /T /F /PID $process.Id | Out-Host
        return "timed out after $testTimeoutMinutes minutes"
    }
    # A script can request a reboot and still exit 0 before Windows goes down.
    if (Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 1074; StartTime = $started } -ErrorAction SilentlyContinue) {
        return "rebooted during test"
    }
    if (-not (Test-Path $resultFile)) { return "gmsa-test.ps1 did not finish" }
    $code = (Get-Content -Path $resultFile -Raw).Trim()
    if ($code -ne "0") { return "exit $code" }
}

try {
    # The test runs only once: if it rebooted the machine, that is a failure.
    if (Test-Path $startedMarker) {
        # Upload what there is; this fails harmlessly if the output was already uploaded.
        try { Copy-Gcs $outDir "$(Get-Attribute "gcs-prefix")/" } catch { Write-Host $_ }
        Set-Status "FAILED: rebooted during test"
        exit 1
    }

    if (-not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
        Set-Status "preparing to join"
        Install-WindowsFeature -Name RSAT-AD-PowerShell | Out-Null
        Get-NetAdapter | Where-Object Status -eq "Up" | Set-DnsClientServerAddress -ServerAddresses (Get-Attribute "dc-ip")

        $password = ConvertTo-SecureString (Get-Attribute "join-password") -AsPlainText -Force
        $credential = New-Object System.Management.Automation.PSCredential("$domainNetbiosName\$joinUser", $password)
        Invoke-WithRetry "domain join" { Add-Computer -DomainName $domainName -Credential $credential -Force }

        Set-Status "rebooting after join"
        Restart-Computer -Force
        exit 0
    }

    Invoke-WithRetry "Active Directory" { Import-Module ActiveDirectory; Get-ADDomain } | Out-Null

    if (-not (Test-Path $rebootedMarker)) {
        Set-Status "waiting for gMSA group membership"
        Invoke-WithRetry "group membership" {
            if (-not (Get-ADGroupMember -Identity $gmsaGroup | Where-Object Name -eq $env:COMPUTERNAME)) {
                throw "$env:COMPUTERNAME is not in $gmsaGroup"
            }
        }
        New-Item -ItemType File -Path $rebootedMarker | Out-Null
        Set-Status "rebooting to refresh group membership"
        Restart-Computer -Force
        exit 0
    }

    Set-Status "testing gMSA"
    Invoke-WithRetry "gMSA install" { Install-ADServiceAccount -Identity $gmsaName }
    Invoke-WithRetry "gMSA test" {
        if (-not (Test-ADServiceAccount -Identity $gmsaName)) { throw "Test-ADServiceAccount returned False" }
    }
    Set-Status "gmsa ok"

    New-Item -ItemType Directory -Force -Path $payloadDir, $agentRoot, $outDir | Out-Null
    $gcsPrefix = Get-Attribute "gcs-prefix"
    Copy-Gcs "$gcsPrefix/in/*" $payloadDir
    # tar handles zips and is much faster than Expand-Archive on a package this size.
    tar.exe -xf "$payloadDir\elastic-agent.zip" -C $agentRoot
    if ($LASTEXITCODE -ne 0) { throw "unpacking elastic-agent.zip failed with exit code $LASTEXITCODE" }
    $agentDirs = @(Get-ChildItem -Path $agentRoot -Directory)
    if ($agentDirs.Count -ne 1) { throw "expected one directory in elastic-agent.zip, found $($agentDirs.Count)" }

    New-Item -ItemType File -Path $startedMarker | Out-Null
    Set-Status "running test"
    $failure = Invoke-Test $agentDirs[0].FullName
    # Uploaded before reporting: the job downloads as soon as it sees the result.
    Copy-Gcs $outDir "$gcsPrefix/"
    if ($failure) {
        Set-Status "FAILED: $failure"
        exit 1
    }
    Set-Status "test ok"
} catch {
    Set-Status "FAILED: $_"
    exit 1
}
