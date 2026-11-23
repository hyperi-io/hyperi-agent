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
Reads the feed and the pinned update keys from update-settings.json beside this script, which
only SYSTEM and Administrators can write. Fetches feed.json and feed.json.sig into a staging
folder only they can write, holds them open against change, and checks the signature against the
pinned keys before reading the feed. The feed must name this install's channel and not have
expired. When it names a newer version than the one installed, the script fetches and holds the
MSI, checks its SHA-256 against the feed, then hands it to Windows Installer. A feed older than
the installed version is refused. Exits non-zero on any refusal, after writing the reason to the
Application log.

-Register writes the settings and adds the daily scheduled task that runs this script as
SYSTEM. -Unregister removes both. Every install and upgrade runs -Register, so the settings
follow the installed package.

.PARAMETER Feed
Register: an https:// URL, or a folder, holding feed.json and the MSI it names. Empty keeps the
site's earlier feed, else the package's default.

.PARAMETER UpdateKey
Register: the RSA public keys a feed's signature may verify against, each the base64 of its
modulus with exponent 65537, comma separated. Empty keeps the site's earlier keys, else the
package's defaults. `none` stands for no key.

.PARAMETER DefaultFeed
Register: the feed this package was built for, used while the site has set none.

.PARAMETER DefaultUpdateKey
Register: the keys this package was built with, used while the site has set none.

.PARAMETER Channel
Register: the release channel this package was built on. A feed for another channel is refused.
#>
[CmdletBinding()]
param(
    [switch] $Register,
    [switch] $Unregister,
    [AllowEmptyString()] [string] $Feed = '',
    [AllowEmptyString()] [AllowEmptyCollection()] [string[]] $UpdateKey = @(),
    [AllowEmptyString()] [string] $DefaultFeed = '',
    [AllowEmptyString()] [AllowEmptyCollection()] [string[]] $DefaultUpdateKey = @(),
    [string] $Channel = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'

$TaskPath = '\HyperI\'
$TaskName = 'Agent update'
$ProductName = 'HyperI Agent'
$SettingsFile = Join-Path $PSScriptRoot 'update-settings.json'
# The newest release the feed has offered, for the agent's heartbeat.
$LatestVersionFile = Join-Path $PSScriptRoot 'latest-version'

function ConvertTo-KeyList([string[]] $Keys) {
    return @($Keys | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
}

# The site's values from an earlier registration stand until new ones are given, and the
# package's own defaults are rewritten each time, so an upgrade that ships a new key takes effect.
function Save-UpdateSettings {
    if (-not $Channel) { throw 'No channel given, so no feed could be matched to this install.' }
    $previous = $null
    if (Test-Path -LiteralPath $SettingsFile) {
        $previous = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
    }
    $siteFeed = $Feed
    if (-not $siteFeed -and $previous) { $siteFeed = [string]$previous.feed }
    $siteKeys = ConvertTo-KeyList $UpdateKey
    if (-not $siteKeys -and $previous) { $siteKeys = @($previous.keys) }
    $defaultKeys = ConvertTo-KeyList $DefaultUpdateKey
    if (-not ($siteFeed -or $DefaultFeed)) { throw 'No update feed given (UPDATEFEED).' }
    if (-not ($siteKeys -or $defaultKeys)) { throw 'No update key given (UPDATEKEY), so no feed could pass the signature check.' }
    $settings = [ordered]@{
        channel = $Channel
        feed = $siteFeed
        keys = @($siteKeys)
        defaultFeed = $DefaultFeed
        defaultKeys = @($defaultKeys)
    }
    $pending = "$SettingsFile.new"
    [IO.File]::WriteAllText($pending, (ConvertTo-Json -InputObject $settings), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $pending -Destination $SettingsFile -Force
}

function Get-UpdateSettings {
    $settings = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
    $feed = if ($settings.feed) { [string]$settings.feed } else { [string]$settings.defaultFeed }
    $keys = if (@($settings.keys).Count) { @($settings.keys) } else { @($settings.defaultKeys) }
    if (-not $feed) { throw "$SettingsFile names no feed." }
    if (-not $keys) { throw "$SettingsFile names no update key, so no feed could pass the signature check." }
    return @{ Feed = $feed; Keys = $keys; Channel = [string]$settings.channel }
}

function Register-UpdateTask {
    Save-UpdateSettings
    # The task carries nothing a site or a release sets, so a running one, which is an update
    # installing this package, is left as it is.
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
    $existing = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing -and ($existing.State -eq 'Running' -or $existing.Actions[0].Arguments -eq $arguments)) { return }
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:00' -RandomDelay (New-TimeSpan -Hours 2)
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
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

function Get-FeedField($Release, [string] $Name) {
    $property = $Release.PSObject.Properties[$Name]
    if (-not $property -or -not $property.Value) { throw "feed.json has no $Name." }
    return [string]$property.Value
}

if ($Unregister) {
    Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $SettingsFile, $LatestVersionFile -Force -ErrorAction SilentlyContinue
    exit 0
}
if ($Register) {
    Register-UpdateTask
    exit 0
}

$staging = $null
$locks = @()
try {
    $settings = Get-UpdateSettings
    $Feed = $settings.Feed
    $staging = New-StagingDirectory
    $feedFile = Join-Path $staging 'feed.json'
    $signatureFile = Join-Path $staging 'feed.json.sig'
    Get-FeedFile 'feed.json' $feedFile
    Get-FeedFile 'feed.json.sig' $signatureFile
    $locks += Lock-File $feedFile
    $locks += Lock-File $signatureFile
    # The bytes checked are the bytes read, so nothing can change the feed between the two.
    $feedBytes = [IO.File]::ReadAllBytes($feedFile)
    $signature = [Convert]::FromBase64String(([IO.File]::ReadAllText($signatureFile)).Trim())
    if (-not (Test-FeedSignature $feedBytes $signature $settings.Keys)) {
        throw 'feed.json is not signed by a pinned update key.'
    }
    $release = [Text.Encoding]::UTF8.GetString($feedBytes) | ConvertFrom-Json
    $channel = Get-FeedField $release 'channel'
    if ($channel -ne $settings.Channel) {
        throw "feed.json is for the $channel channel, and this install follows $($settings.Channel)."
    }
    $expires = [DateTimeOffset]::MinValue
    $expiresText = Get-FeedField $release 'expires'
    if (-not [DateTimeOffset]::TryParseExact($expiresText, "yyyy-MM-dd'T'HH:mm:ss'Z'",
            [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref] $expires)) {
        throw "feed.json expires at $expiresText, which is not a UTC time such as 2026-01-31T00:00:00Z."
    }
    if ($expires -le [DateTimeOffset]::UtcNow) {
        throw "feed.json expired at $($expires.ToString('u'))."
    }
    $wanted = [version](Get-FeedField $release 'version')
    $installed = Get-InstalledVersion
    if ($installed -and $wanted -lt $installed) {
        throw "feed.json offers $wanted, which is older than the installed $installed."
    }
    $latestPending = "$LatestVersionFile.new"
    [IO.File]::WriteAllText($latestPending, "$wanted`n", (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $latestPending -Destination $LatestVersionFile -Force
    if ($installed -and $wanted -eq $installed) {
        Write-Output "Up to date: $installed installed, the feed has $wanted."
        exit 0
    }
    $msiName = Get-FeedField $release 'msi'
    if ($msiName -notmatch '^[A-Za-z0-9._-]+\.msi$') {
        throw "The feed names $msiName, which is not a plain MSI file name."
    }
    $msi = Join-Path $staging $msiName
    Get-FeedFile $msiName $msi
    $locks += Lock-File $msi
    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    $feedHash = Get-FeedField $release 'sha256'
    if ($hash -ne $feedHash.ToUpperInvariant()) {
        throw "$msiName has SHA-256 $hash, and the feed says $feedHash."
    }
    # In the staging folder, which only SYSTEM and Administrators can write.
    $log = Join-Path $staging 'msiexec.log'
    # 1618: another installation is running. It is waited out for up to 10 minutes.
    $until = (Get-Date).AddMinutes(10)
    do {
        $process = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
        if ($process.ExitCode -ne 1618) { break }
        Start-Sleep -Seconds 15
    } while ((Get-Date) -lt $until)
    if ($process.ExitCode -notin 0, 3010) {
        $tail = if (Test-Path -LiteralPath $log) { (Get-Content -LiteralPath $log -Tail 20) -join "`n" } else { 'It wrote no log.' }
        throw "Windows Installer exited $($process.ExitCode) installing $wanted. The end of its log:`n$tail"
    }
    Write-Output "Installed $wanted over $installed."
} catch {
    # A scheduled task's output goes nowhere, so a refusal or failure is written where an
    # admin looks. The source registers on first use, which SYSTEM may do.
    [Diagnostics.EventLog]::WriteEntry('HyperIAgent', "The update task stopped: $($_.Exception.Message)", 'Error')
    throw
} finally {
    foreach ($lock in $locks) { $lock.Dispose() }
    if ($staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
}
