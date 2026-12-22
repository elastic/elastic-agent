# GCE startup script for the throwaway domain controller. It runs on every boot, so each
# phase is safe to repeat: promote the forest and reboot, then create the gMSA objects,
# then add the member computer to the gMSA group once it has joined.
# Progress is reported through the "gmsa/status" guest attribute.

$ErrorActionPreference = "Stop"
$global:ProgressPreference = "SilentlyContinue"

$domainName = "elastic-agent.test"
$domainNetbiosName = "EAGMSA"
$gmsaName = "svc-eagmsa" # samAccountName (name + trailing "$") must be 15 chars or fewer
$gmsaGroup = "gMSA-ElasticAgent-Hosts"
$joinUser = "pipelinejoin"
# Negative cases for the tests: a user without admin rights and a gMSA the member cannot use.
$plainUser = "eaplainuser"
$deniedGmsaName = "svc-eadenied"
$deniedGmsaGroup = "gMSA-ElasticAgent-Denied" # stays empty

# IP rather than metadata.google.internal: DNS changes while the domain is being set up.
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

try {
    if ((Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4) {
        Set-Status "installing AD DS"
        Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null

        # The local Administrator becomes the domain Administrator, so it needs a password.
        # Neither this nor the recovery password is ever needed again.
        $random = [guid]::NewGuid().ToString("N") + "Aa1!"
        $securePassword = ConvertTo-SecureString $random -AsPlainText -Force
        Set-LocalUser -Name "Administrator" -Password $securePassword
        # Install-ADDSForest rejects an Administrator flagged as not requiring a password.
        net user Administrator /passwordreq:yes | Out-Null

        Set-Status "promoting forest"
        Import-Module ADDSDeployment
        Install-ADDSForest `
            -DomainName $domainName `
            -DomainNetbiosName $domainNetbiosName `
            -DomainMode "WinThreshold" `
            -ForestMode "WinThreshold" `
            -InstallDns:$true `
            -CreateDnsDelegation:$false `
            -SafeModeAdministratorPassword $securePassword `
            -NoRebootOnCompletion:$true `
            -Force:$true | Out-Null

        Set-Status "rebooting after promotion"
        Restart-Computer -Force
        exit 0
    }

    Set-Status "waiting for AD"
    Invoke-WithRetry "Active Directory" { Import-Module ActiveDirectory; Get-ADDomain } | Out-Null
    # GCE's metadata server doubles as the VPC resolver.
    Invoke-WithRetry "DNS forwarder" { Set-DnsServerForwarder -IPAddress "169.254.169.254" } | Out-Null

    Set-Status "creating gMSA"
    # Backdated to skip the ~10h replication margin: there is only this one throwaway DC.
    Invoke-WithRetry "KDS root key" {
        if (-not (Get-KdsRootKey)) { Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null }
    }
    Invoke-WithRetry "gMSA group" {
        if (-not (Get-ADGroup -Filter "Name -eq '$gmsaGroup'")) {
            New-ADGroup -Name $gmsaGroup -GroupScope Global -GroupCategory Security
        }
    }
    Invoke-WithRetry "gMSA account" {
        if (-not (Get-ADServiceAccount -Filter "Name -eq '$gmsaName'")) {
            New-ADServiceAccount -Name $gmsaName `
                -DNSHostName "$gmsaName.$domainName" `
                -PrincipalsAllowedToRetrieveManagedPassword $gmsaGroup
        }
    }
    Invoke-WithRetry "denied gMSA group" {
        if (-not (Get-ADGroup -Filter "Name -eq '$deniedGmsaGroup'")) {
            New-ADGroup -Name $deniedGmsaGroup -GroupScope Global -GroupCategory Security
        }
    }
    Invoke-WithRetry "denied gMSA account" {
        if (-not (Get-ADServiceAccount -Filter "Name -eq '$deniedGmsaName'")) {
            New-ADServiceAccount -Name $deniedGmsaName `
                -DNSHostName "$deniedGmsaName.$domainName" `
                -PrincipalsAllowedToRetrieveManagedPassword $deniedGmsaGroup
        }
    }
    Invoke-WithRetry "plain user" {
        if (-not (Get-ADUser -Filter "SamAccountName -eq '$plainUser'")) {
            New-ADUser -Name $plainUser -SamAccountName $plainUser -Enabled $true `
                -AccountPassword (ConvertTo-SecureString (Get-Attribute "user-password") -AsPlainText -Force)
        }
    }
    # A plain domain user is enough to join a computer (ms-DS-MachineAccountQuota).
    Invoke-WithRetry "join account" {
        if (-not (Get-ADUser -Filter "SamAccountName -eq '$joinUser'")) {
            New-ADUser -Name $joinUser -SamAccountName $joinUser -Enabled $true `
                -AccountPassword (ConvertTo-SecureString (Get-Attribute "join-password") -AsPlainText -Force)
        }
    }
    Set-Status "ready"

    $memberName = Get-Attribute "member-name"
    Write-Host "Waiting for $memberName to join the domain"
    $deadline = (Get-Date).AddMinutes(30)
    while (-not (Get-ADComputer -Filter "Name -eq '$memberName'")) {
        if ((Get-Date) -gt $deadline) { throw "$memberName never joined the domain" }
        Start-Sleep -Seconds 10
    }
    Add-ADGroupMember -Identity $gmsaGroup -Members "$memberName`$"
    Set-Status "member added"
} catch {
    Set-Status "FAILED: $_"
    exit 1
}
