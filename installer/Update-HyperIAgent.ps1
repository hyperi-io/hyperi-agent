# Project:   hyperi-agent
# File:      installer/Update-HyperIAgent.ps1
# Purpose:   The opt-in update task: installs a newer agent MSI from a signed feed
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Windows PowerShell 5.1 ships with every Windows the agent supports, so nothing is installed.
#Requires -Version 5.1

<#
.SYNOPSIS
Installs a newer HyperI Agent from the release feed when the feed's signature and the MSI's hash
check out.

.DESCRIPTION
Fetches feed.json (version, msi, sha256) and feed.json.sig into a folder only SYSTEM and
Administrators can write, holds them open against change, and checks the signature against the
pinned update keys before reading the feed. When the feed names a newer version than the one
installed, it fetches and holds the MSI, checks its SHA-256 against the feed, then hands it to
Windows Installer. Exits non-zero on any refusal.

-Register and -Unregister add and remove the daily scheduled task that runs it as SYSTEM.

.PARAMETER Feed
An https:// URL, or a folder, holding feed.json and the MSI it names.

.PARAMETER UpdateKey
The RSA public keys a feed's signature may verify against, each the base64 of its modulus with
exponent 65537, comma separated. `none` stands for no key.
#>
[CmdletBinding(DefaultParameterSetName = 'Update')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [Parameter(Mandatory, ParameterSetName = 'Register')]
    [string] $Feed,

    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [Parameter(ParameterSetName = 'Register')]
    [AllowEmptyString()] [AllowEmptyCollection()]
    [string[]] $UpdateKey = @(),

    [Parameter(Mandatory, ParameterSetName = 'Register')] [switch] $Register,
    [Parameter(Mandatory, ParameterSetName = 'Unregister')] [switch] $Unregister
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$TaskPath = '\HyperI\'
$TaskName = 'Agent update'
$ProductName = 'HyperI Agent'

function Register-UpdateTask {
    $keys = Get-UpdateKeys
    $existing = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    # A running task is the update installing this package, and an upgrade given no key keeps
    # the task it finds: either way its definition stays as it is.
    if ($existing -and ($existing.State -eq 'Running' -or -not $keys)) { return }
    if (-not $keys) { throw 'No update key given (UPDATEKEY), so no feed could pass the signature check.' }
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Feed "{1}" -UpdateKey "{2}"' -f $PSCommandPath, $Feed, ($keys -join ',')
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:00' -RandomDelay (New-TimeSpan -Hours 2)
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
}

function Get-UpdateKeys {
    return @($UpdateKey | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
}

function New-StagingDirectory {
    # Only SYSTEM and Administrators can write here, so nothing unelevated can swap a file in.
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    $path = Join-Path (Join-Path $env:SystemRoot 'Temp') ('hyperi-agent-update-' + [IO.Path]::GetRandomFileName())
    [void][IO.Directory]::CreateDirectory($path, $security)
    return $path
}

function Get-FeedFile([string] $Name, [string] $Target) {
    if ($Feed -match '^https://') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri ($Feed.TrimEnd('/') + '/' + $Name) -OutFile $Target -UseBasicParsing
    } elseif ($Feed -match '^[a-z]+://') {
        throw "The feed $Feed is not https://."
    } else {
        Copy-Item -LiteralPath (Join-Path $Feed $Name) -Destination $Target
    }
}

function Get-InstalledVersion {
    $entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq $ProductName } |
        Select-Object -First 1
    if ($entry) { return [version]$entry.DisplayVersion }
    return $null
}

function Lock-File([string] $Path) {
    # Other processes may read the file but not change, replace or delete it while the handle is open.
    return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
}

# True when `$Signature` is an RSA PKCS#1 v1.5 SHA-256 signature of `$Data` under one of `$Keys`.
function Test-FeedSignature([byte[]] $Data, [byte[]] $Signature, [string[]] $Keys) {
    foreach ($key in $Keys) {
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        try {
            $parameters = New-Object Security.Cryptography.RSAParameters
            $parameters.Modulus = [Convert]::FromBase64String($key)
            $parameters.Exponent = [byte[]](1, 0, 1)
            $rsa.ImportParameters($parameters)
            if ($rsa.VerifyData($Data, 'SHA256', $Signature)) { return $true }
        } finally {
            $rsa.Dispose()
        }
    }
    return $false
}

if ($Unregister) {
    Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    exit 0
}
if ($Register) {
    Register-UpdateTask
    exit 0
}

$keys = Get-UpdateKeys
$staging = New-StagingDirectory
$locks = @()
try {
    if (-not $keys) { throw 'No update key given, so no feed could pass the signature check.' }
    $feedFile = Join-Path $staging 'feed.json'
    $signatureFile = Join-Path $staging 'feed.json.sig'
    Get-FeedFile 'feed.json' $feedFile
    Get-FeedFile 'feed.json.sig' $signatureFile
    $locks += Lock-File $feedFile
    $locks += Lock-File $signatureFile
    # The bytes checked are the bytes read, so nothing can change the feed between the two.
    $feedBytes = [IO.File]::ReadAllBytes($feedFile)
    $signature = [Convert]::FromBase64String(([IO.File]::ReadAllText($signatureFile)).Trim())
    if (-not (Test-FeedSignature $feedBytes $signature $keys)) {
        throw 'feed.json is not signed by a pinned update key.'
    }
    $release = [Text.Encoding]::UTF8.GetString($feedBytes) | ConvertFrom-Json
    $wanted = [version]$release.version
    $installed = Get-InstalledVersion
    if ($installed -and $wanted -le $installed) {
        Write-Output "Up to date: $installed installed, the feed has $wanted."
        exit 0
    }
    if ($release.msi -notmatch '^[A-Za-z0-9._-]+\.msi$') {
        throw "The feed names $($release.msi), which is not a plain MSI file name."
    }
    $msi = Join-Path $staging $release.msi
    Get-FeedFile $release.msi $msi
    $locks += Lock-File $msi
    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    if ($hash -ne ([string]$release.sha256).ToUpperInvariant()) {
        throw "$($release.msi) has SHA-256 $hash, and the feed says $($release.sha256)."
    }
    $log = Join-Path $env:ProgramData 'HyperI\Agent\state\update.log'
    # 1618: another installation is running. It is waited out for up to 10 minutes.
    $until = (Get-Date).AddMinutes(10)
    do {
        $process = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
        if ($process.ExitCode -ne 1618) { break }
        Start-Sleep -Seconds 15
    } while ((Get-Date) -lt $until)
    if ($process.ExitCode -notin 0, 3010) {
        throw "Windows Installer exited $($process.ExitCode) installing $wanted. Its log: $log"
    }
    Write-Output "Installed $wanted over $installed."
} catch {
    # A scheduled task's output goes nowhere, so a refusal or failure is written where an
    # admin looks. The source registers on first use, which SYSTEM may do.
    [Diagnostics.EventLog]::WriteEntry('HyperIAgent', "The update task stopped: $($_.Exception.Message)", 'Error')
    throw
} finally {
    foreach ($lock in $locks) { $lock.Dispose() }
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}
