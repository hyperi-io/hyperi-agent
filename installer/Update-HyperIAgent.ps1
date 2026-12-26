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
check out, and puts the previous release back when the new one is unhealthy.

.DESCRIPTION
Reads the feed and the pinned update keys from update-settings.json beside this script, which
only SYSTEM and Administrators can write. Fetches feed.json and feed.json.sig into a staging
folder only they can write, holds them open against change, and checks the signature against the
pinned keys before reading the feed. The feed must name this install's channel and not have
expired. A feed older than the installed version is refused.

A newer release is installed when the feed holds no `hold`, it is not the version this task last
rolled back, and this host's ring bucket (0-99, from the MachineGuid or UPDATERING) is below the
percent of the latest `rollout` stage reached. A host below the feed's `minimum_safe` skips the
ring wait. Before installing, the script fetches the installed release from the feed's
v<installed> folder and checks it the same way, and copies the cursors and the last good config.
For healthWindowSeconds after the install it watches for a crash, a refused config, or a sink that
starts failing. A check the agent already failed before the install is left out, except that 3
crashes or error stops always fail a release, and event 41 says so. An unhealthy release is
replaced by the previous one with ALLOWDOWNGRADE=1, and skipped until the feed names another,
whether or not putting the previous one back worked.

A run that accepts the feed writes update-status.json beside this script, which the agent's
heartbeat reports. A refusal or failure exits non-zero after writing the reason to the Application
log. A refused feed leaves the status as it was, so its `checked` time falls behind.

-Register writes the settings and adds the daily scheduled task that runs this script as
SYSTEM. -Unregister removes both. Every install and upgrade runs -Register, so the settings
follow the installed package. -Undo puts back what the last -Register replaced, for an install that
failed after it.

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

.PARAMETER Ring
Register: this host's ring bucket, 0 to 99, where 0 installs first. Empty keeps the site's
earlier bucket, else the one derived from the MachineGuid.

.PARAMETER StateFolder
Register: the agent's state folder, whose cursors and last good config a rollback restores. The
files of a config that sets its own state_dir stay as the newer release left them.
#>
[CmdletBinding()]
param(
    [switch] $Register,
    [switch] $Unregister,
    [switch] $Undo,
    [AllowEmptyString()] [string] $Feed = '',
    [AllowEmptyString()] [AllowEmptyCollection()] [string[]] $UpdateKey = @(),
    [AllowEmptyString()] [string] $DefaultFeed = '',
    [AllowEmptyString()] [AllowEmptyCollection()] [string[]] $DefaultUpdateKey = @(),
    [string] $Channel = '',
    [AllowEmptyString()] [string] $Ring = '',
    [AllowEmptyString()] [string] $StateFolder = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ProgressPreference = 'SilentlyContinue'

$TaskPath = '\HyperI\'
$TaskName = 'Agent update'
$ProductName = 'HyperI Agent'
$ServiceName = 'HyperIAgent'
$AgentExe = Join-Path $PSScriptRoot 'hyperi-agent.exe'
$SettingsFile = Join-Path $PSScriptRoot 'update-settings.json'
# The settings the last registration replaced, empty when there were none. The MSI deletes it once
# an install is done.
$ReplacedFile = "$SettingsFile.replaced"
# What the task last found, for the agent's heartbeat.
$StatusFile = Join-Path $PSScriptRoot 'update-status.json'
# The release a run is installing or watching, which a run that Windows ends leaves behind.
$WatchFile = Join-Path $PSScriptRoot 'update-watch.json'
# What releases before update-status.json wrote.
$OldVersionFile = Join-Path $PSScriptRoot 'latest-version'
$DefaultHealthWindowSeconds = 900
# How many crashes or error stops fail a release on an agent that had one in the day before.
$LoopFailures = 3
$UtcFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"

function ConvertTo-KeyList([string[]] $Keys) {
    return @($Keys | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
}

function Get-OptionalField($Object, [string] $Name) {
    if (-not $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Write-JsonFile([string] $Path, $Value) {
    $pending = "$Path.new"
    [IO.File]::WriteAllText($pending, (ConvertTo-Json -InputObject $Value -Depth 4), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $pending -Destination $Path -Force
}

# The site's values from an earlier registration stand until new ones are given, and the
# package's own defaults are rewritten each time, so an upgrade that ships a new key takes effect.
function Save-UpdateSettings {
    if (-not $Channel) { throw 'No channel given, so no feed could be matched to this install.' }
    $previous = $null
    if (Test-Path -LiteralPath $SettingsFile) {
        $previous = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
    }
    # The MSI puts a space after the feed.
    $siteFeed = $Feed.Trim()
    if (-not $siteFeed -and $previous) { $siteFeed = [string]$previous.feed }
    $siteKeys = ConvertTo-KeyList $UpdateKey
    if (-not $siteKeys -and $previous) { $siteKeys = @($previous.keys) }
    $defaultKeys = ConvertTo-KeyList $DefaultUpdateKey
    if (-not ($siteFeed -or $DefaultFeed)) { throw 'No update feed given (UPDATEFEED).' }
    if (-not ($siteKeys -or $defaultKeys)) { throw 'No update key given (UPDATEKEY), so no feed could pass the signature check.' }
    $siteRing = $null
    if ($Ring) {
        $parsed = 0
        if (-not [int]::TryParse($Ring, [ref] $parsed) -or $parsed -lt 0 -or $parsed -gt 99) {
            throw "UPDATERING is $Ring, and it takes a whole number from 0 to 99."
        }
        $siteRing = $parsed
    } else {
        $siteRing = Get-OptionalField $previous 'ring'
    }
    $state = if ($StateFolder) { $StateFolder } else { [string](Get-OptionalField $previous 'stateFolder') }
    $window = Get-OptionalField $previous 'healthWindowSeconds'
    if ($null -eq $window) { $window = $DefaultHealthWindowSeconds }
    Write-JsonFile $SettingsFile ([ordered]@{
        channel = $Channel
        feed = $siteFeed
        keys = @($siteKeys)
        defaultFeed = $DefaultFeed
        defaultKeys = @($defaultKeys)
        ring = $siteRing
        stateFolder = $state
        healthWindowSeconds = [int]$window
    })
}

function Get-UpdateSettings {
    $settings = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
    $feed = if ($settings.feed) { [string]$settings.feed } else { [string]$settings.defaultFeed }
    $keys = if (@($settings.keys).Count) { @($settings.keys) } else { @($settings.defaultKeys) }
    if (-not $feed) { throw "$SettingsFile names no feed." }
    if (-not $keys) { throw "$SettingsFile names no update key, so no feed could pass the signature check." }
    $window = Get-OptionalField $settings 'healthWindowSeconds'
    return @{
        Feed = $feed
        Keys = $keys
        Channel = [string]$settings.channel
        Ring = Get-OptionalField $settings 'ring'
        StateFolder = [string](Get-OptionalField $settings 'stateFolder')
        HealthWindowSeconds = if ($null -ne $window) { [int]$window } else { $DefaultHealthWindowSeconds }
    }
}

# Lets the task start and carry on without mains power, which Windows denies a task by default. A
# laptop unplugged in the health window would keep an unhealthy release.
function Enable-TaskOnBattery($Task) {
    if ($Task.Settings.DisallowStartIfOnBatteries -or $Task.Settings.StopIfGoingOnBatteries) {
        $Task.Settings.DisallowStartIfOnBatteries = $false
        $Task.Settings.StopIfGoingOnBatteries = $false
        Set-ScheduledTask -InputObject $Task | Out-Null
    }
}

function Remove-Registration {
    Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $SettingsFile, $ReplacedFile, "$ReplacedFile.new", $StatusFile, $WatchFile, $OldVersionFile -Force -ErrorAction SilentlyContinue
}

function Save-ReplacedSettings {
    [IO.File]::Delete($ReplacedFile)
    $replaced = if (Test-Path -LiteralPath $SettingsFile) { [IO.File]::ReadAllText($SettingsFile) } else { '' }
    # Under its name once whole, as an empty one says there was no registration.
    [IO.File]::WriteAllText("$ReplacedFile.new", $replaced)
    [IO.File]::Move("$ReplacedFile.new", $ReplacedFile)
}

# Does nothing when the failed install never reached its registration.
function Undo-Registration {
    if (-not (Test-Path -LiteralPath $ReplacedFile)) { return }
    if ((Get-Item -LiteralPath $ReplacedFile).Length) {
        Move-Item -LiteralPath $ReplacedFile -Destination $SettingsFile -Force
    } else {
        Remove-Registration
    }
}

function Register-UpdateTask {
    Save-ReplacedSettings
    Save-UpdateSettings
    # The task carries nothing a site or a release sets, so a running one, which is an update
    # installing this package, is left as it is.
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
    $existing = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing -and $existing.State -eq 'Running') { return }
    if ($existing -and $existing.Actions[0].Arguments -eq $arguments) {
        Enable-TaskOnBattery $existing
        return
    }
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Daily -At '03:00' -RandomDelay (New-TimeSpan -Hours 2)
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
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

# The folder a release was published to, beside the feed's own: latest/ and v<version>/ share a
# parent. A feed at the top of a site or drive has its releases below it.
function Get-ReleaseBase([string] $Base, [version] $Version) {
    if ($Base -match '^https://[^/]+/*$') { return $Base.TrimEnd('/') + "/v$Version" }
    if ($Base -match '^https://') {
        $trimmed = $Base.TrimEnd('/')
        return $trimmed.Substring(0, $trimmed.LastIndexOf('/')) + "/v$Version"
    }
    # Split-Path throws on a bare `C:`.
    $parent = [IO.Path]::GetDirectoryName($Base.TrimEnd('\', '/'))
    if (-not $parent) { $parent = $Base }
    return Join-Path $parent "v$Version"
}

function Get-FeedFile([string] $Base, [string] $Name, [string] $Target) {
    if ($Base -match '^https://') {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri ($Base.TrimEnd('/') + '/' + $Name) -OutFile $Target -UseBasicParsing
    } elseif ($Base -match '^[a-z]+://') {
        throw "The feed $Base is not https://."
    } else {
        Copy-Item -LiteralPath (Join-Path $Base $Name) -Destination $Target
    }
}

# Reads the two values it needs and no others, as Get-ItemProperty throws on another product's
# malformed one.
function Get-InstalledVersion {
    foreach ($key in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        try {
            $name = $key.GetValue('DisplayName')
        } catch {
            continue
        }
        if ($name -eq $ProductName) { return [version]$key.GetValue('DisplayVersion') }
    }
    return $null
}

# The version of the exe on disk, which Windows Installer can leave in place under another
# product version.
function Get-ExeVersion {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($AgentExe)
    return New-Object version($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart)
}

function Lock-File([string] $Path) {
    # Other processes may read the file but not change, replace or delete it while the handle is open.
    return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
}

# True when `$Signature` is an RSA PKCS#1 v1.5 signature of `$Data` over SHA-384, or SHA-256 from
# releases signed before SHA-384, under one of `$Keys`.
function Test-FeedSignature([byte[]] $Data, [byte[]] $Signature, [string[]] $Keys) {
    foreach ($key in $Keys) {
        $rsa = New-Object Security.Cryptography.RSACryptoServiceProvider
        try {
            $parameters = New-Object Security.Cryptography.RSAParameters
            $parameters.Modulus = [Convert]::FromBase64String($key)
            $parameters.Exponent = [byte[]](1, 0, 1)
            $rsa.ImportParameters($parameters)
            if ($rsa.VerifyData($Data, 'SHA384', $Signature) -or $rsa.VerifyData($Data, 'SHA256', $Signature)) { return $true }
        } finally {
            $rsa.Dispose()
        }
    }
    return $false
}

function Get-FeedField($Release, [string] $Name) {
    $value = Get-OptionalField $Release $Name
    if (-not $value) { throw "feed.json has no $Name." }
    return [string]$value
}

function ConvertFrom-UtcTime([string] $Text, [string] $What) {
    $time = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParseExact($Text, $UtcFormat, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal, [ref] $time)) {
        throw "feed.json $What $Text, which is not a UTC time such as 2026-01-31T00:00:00Z."
    }
    return $time
}

# Fetches feed.json and its signature from `$Base` into `$Dir`, holds both, and returns the feed
# once its signature and channel check out.
function Read-SignedFeed([string] $Base, [string] $Dir, $Settings, [Collections.ArrayList] $Locks) {
    New-Item -ItemType Directory -Force $Dir | Out-Null
    $feedFile = Join-Path $Dir 'feed.json'
    $signatureFile = Join-Path $Dir 'feed.json.sig'
    Get-FeedFile $Base 'feed.json' $feedFile
    Get-FeedFile $Base 'feed.json.sig' $signatureFile
    [void]$Locks.Add((Lock-File $feedFile))
    [void]$Locks.Add((Lock-File $signatureFile))
    # The bytes checked are the bytes read, so nothing can change the feed between the two.
    $feedBytes = [IO.File]::ReadAllBytes($feedFile)
    $signature = [Convert]::FromBase64String(([IO.File]::ReadAllText($signatureFile)).Trim())
    if (-not (Test-FeedSignature $feedBytes $signature $Settings.Keys)) {
        throw "$Base/feed.json is not signed by a pinned update key."
    }
    $release = [Text.Encoding]::UTF8.GetString($feedBytes) | ConvertFrom-Json
    $releaseChannel = Get-FeedField $release 'channel'
    if ($releaseChannel -ne $Settings.Channel) {
        throw "feed.json is for the $releaseChannel channel, and this install follows $($Settings.Channel)."
    }
    return $release
}

# Fetches the MSI `$Release` names into `$Dir`, holds it, and returns its path once its hash
# matches the feed.
function Get-ReleaseMsi([string] $Base, $Release, [string] $Dir, [Collections.ArrayList] $Locks) {
    $msiName = Get-FeedField $Release 'msi'
    if ($msiName -notmatch '^[A-Za-z0-9._-]+\.msi$') {
        throw "The feed names $msiName, which is not a plain MSI file name."
    }
    $msi = Join-Path $Dir $msiName
    Get-FeedFile $Base $msiName $msi
    [void]$Locks.Add((Lock-File $msi))
    Assert-MsiHash $msi $Release
    return $msi
}

# Checks SHA-384, or SHA-256 for a feed from v0.3.8 or before, which a rollback can read.
function Assert-MsiHash([string] $Msi, $Release) {
    $bits = if (Get-OptionalField $Release 'sha384') { 384 } else { 256 }
    $hash = (Get-FileHash -LiteralPath $Msi -Algorithm "SHA$bits").Hash
    $feedHash = Get-FeedField $Release "sha$bits"
    if ($hash -ne $feedHash.ToUpperInvariant()) {
        throw "$(Split-Path $Msi -Leaf) has SHA-$bits $hash, and the feed says $feedHash."
    }
}

# This host's place in the rollout, 0 to 99: the site's UPDATERING, else from the MachineGuid,
# so it stays the same across releases.
function Get-RingBucket($Settings) {
    if ($null -ne $Settings.Ring) { return [int]$Settings.Ring }
    $guid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($guid.ToLowerInvariant()))
    } finally {
        $sha.Dispose()
    }
    return [int]([BitConverter]::ToUInt64($digest, 0) % 100)
}

# The percent of hosts the release is offered to now: the latest `rollout` stage reached, 0
# before the first, and 100 with no rollout.
function Get-RolloutPercent($Release) {
    $rollout = Get-OptionalField $Release 'rollout'
    if ($null -eq $rollout) { return 100 }
    $percent = 0
    $latest = [DateTimeOffset]::MinValue
    foreach ($stage in @($rollout)) {
        $from = ConvertFrom-UtcTime ([string](Get-OptionalField $stage 'from')) 'rollout stage starts at'
        $stagePercent = Get-OptionalField $stage 'percent'
        if ($stagePercent -isnot [int] -and $stagePercent -isnot [long] -or $stagePercent -lt 0 -or $stagePercent -gt 100) {
            throw "feed.json has a rollout stage of $stagePercent percent, and it takes 0 to 100."
        }
        if ($from -le [DateTimeOffset]::UtcNow -and $from -ge $latest) {
            $latest = $from
            $percent = [int]$stagePercent
        }
    }
    return $percent
}

function Write-AgentEvent([int] $Id, [string] $Type, [string] $Message) {
    # The MSI registers the source.
    [Diagnostics.EventLog]::WriteEntry($ServiceName, $Message, $Type, $Id)
}

function Write-UpdateStatus([string] $State, $Latest, $MinimumSafe, [bool] $Below, $RolledBackFrom) {
    Write-JsonFile $StatusFile ([ordered]@{
        state = $State
        latest = if ($Latest) { [string]$Latest } else { $null }
        minimum_safe = if ($MinimumSafe) { [string]$MinimumSafe } else { $null }
        below_minimum_safe = $Below
        rolled_back_from = if ($RolledBackFrom) { [string]$RolledBackFrom } else { $null }
        checked = [DateTimeOffset]::UtcNow.ToString($UtcFormat, [Globalization.CultureInfo]::InvariantCulture)
    })
}

function Get-PreviousRollback {
    if (-not (Test-Path -LiteralPath $StatusFile)) { return $null }
    try {
        $value = Get-OptionalField ([IO.File]::ReadAllText($StatusFile) | ConvertFrom-Json) 'rolled_back_from'
        if ($value) { return [version]$value }
    } catch {
        return $null
    }
    return $null
}

function Get-AgentEvents([string] $Log, [string] $Provider, [int[]] $Ids, [datetime] $Since) {
    return @(Get-WinEvent -FilterHashtable @{ LogName = $Log; ProviderName = $Provider; Id = $Ids; StartTime = $Since } -ErrorAction SilentlyContinue)
}

# When the agent last wrote event `$Id`, as UTC, from the time it keeps in its state folder, or
# $null. The Application log is not read, as any local user can write it under the agent's source.
function Get-AgentEventTime([string] $StateFolder, [int] $Id) {
    if (-not $StateFolder) { return $null }
    $file = Join-Path $StateFolder "events\$Id.last"
    try {
        $seconds = [long]([IO.File]::ReadAllText($file).Trim())
        return [DateTimeOffset]::FromUnixTimeSeconds($seconds).UtcDateTime
    } catch {
        return $null
    }
}

# Whether the agent wrote event `$Id` at or after `$Since`.
function Test-AgentEventSince([string] $StateFolder, [int] $Id, [datetime] $Since) {
    $at = Get-AgentEventTime $StateFolder $Id
    return [bool]($at -and $at -ge $Since.ToUniversalTime().AddSeconds(-1))
}

# The service's crashes at or after `$Since`, from the System log, which a signed-in user can only read.
function Get-Crashes([datetime] $Since) {
    return @(Get-AgentEvents 'System' 'Service Control Manager' @(7031, 7034) $Since |
        Where-Object { $_.Properties.Count -gt 0 -and $_.Properties[0].Value -eq $ProductName })
}

# Why the service failed at or after `$Since`: a crash or an error stop. $null when it did not.
function Get-ServiceFailure([datetime] $Since, [string] $StateFolder) {
    $crashes = @(Get-Crashes $Since)
    if ($crashes) { return "the service terminated unexpectedly (event $($crashes[0].Id))" }
    if (Test-AgentEventSince $StateFolder 3 $Since) { return 'the agent wrote event 3' }
    return $null
}

# When the service crashed or last stopped on an error, at or after `$Since`, as UTC.
function Get-FailureTimes([datetime] $Since, [string] $StateFolder) {
    foreach ($crash in Get-Crashes $Since) { $crash.TimeCreated.ToUniversalTime() }
    if (Test-AgentEventSince $StateFolder 3 $Since) { Get-AgentEventTime $StateFolder 3 }
}

# How many failures `$Times` holds. The service restarts 60 s after one, so times within 30 s are
# the same failure, seen in the System log and in event 3.
function Measure-Failures([datetime[]] $Times) {
    $count = 0
    $last = [datetime]::MinValue
    foreach ($time in $Times | Sort-Object) {
        if (($time - $last).TotalSeconds -gt 30) { $count++; $last = $time }
    }
    return $count
}

# When the running service's process started, or $null when it does not run.
function Get-ServiceStart {
    $service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    if (-not $service -or $service.State -ne 'Running') { return $null }
    $process = Get-Process -Id $service.ProcessId -ErrorAction SilentlyContinue
    # It can end between the two lines, and a process that has ended has no start time.
    try { if ($process) { return $process.StartTime } } catch { return $null }
    return $null
}

# Windows can say a service runs for a second after its process has crashed.
function Test-ServiceRunning { return [bool](Get-ServiceStart) }

# Whether a service that does not run has just failed, so Windows starts it again 60 s after. A crash can
# reach the System log 3 s late. Until then the service says it runs with no process, or that its process
# ended, exit code 1067, which it keeps until its next start.
function Test-JustFailed([string] $StateFolder) {
    $since = (Get-Date).AddMinutes(-2)
    $until = (Get-Date).AddSeconds(5)
    while (-not (Get-ServiceFailure $since $StateFolder)) {
        $service = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        $ended = $service -and ($service.State -eq 'Running' -or $service.ExitCode -eq 1067)
        if (-not $ended -or (Get-Date) -ge $until) { return $false }
        Start-Sleep -Milliseconds 500
    }
    return $true
}

# Whether the sink was failing at or after `$Since` and has not recovered: event 10 with no later 11.
function Test-SinkFailing([string] $StateFolder, [datetime] $Since) {
    if (-not (Test-AgentEventSince $StateFolder 10 $Since)) { return $false }
    $recovered = Get-AgentEventTime $StateFolder 11
    return [bool](-not $recovered -or $recovered -lt (Get-AgentEventTime $StateFolder 10))
}

# What is wrong with the agent now, so a release installed next is judged on what got worse. A
# failure counts for a day, and an agent on its last good config writes event 30 at every start.
function Get-Trouble([string] $StateFolder) {
    $yesterday = (Get-Date).AddHours(-24)
    $started = Get-ServiceStart
    # Windows starts the service again 60 s after a failure, so one that just failed is not stopped.
    if (-not $started -and (Test-JustFailed $StateFolder) -and (Wait-ServiceRunning 90)) {
        $started = Get-ServiceStart
    }
    # The service says it runs some seconds before it writes event 30.
    if ($started -and $started -gt (Get-Date).AddSeconds(-15)) { Start-Sleep -Seconds 15 }
    # A running agent writes event 10 again while its sink fails, so one from before a start an hour
    # ago is over, though no event 11 followed it.
    $sinkSince = if ($started -and $started -lt (Get-Date).AddHours(-1) -and $started -gt $yesterday) { $started } else { $yesterday }
    return @{
        Stopped = -not $started
        Failing = [bool](Get-ServiceFailure $yesterday $StateFolder)
        ConfigRefused = [bool]($started -and (Test-AgentEventSince $StateFolder 30 $started))
        SinkFailing = Test-SinkFailing $StateFolder $sinkSince
    }
}

# What Test-ReleaseHealth loosens or leaves out because of `$Before`, for event 41, or ''.
function Get-CheckNote([hashtable] $Before) {
    if ($Before.Stopped) { return ' The agent was stopped before the install, so the release was not watched.' }
    $note = ''
    if ($Before.Failing) {
        $note = " The crash check was loosened to $LoopFailures or more crashes or error stops, as the agent had one in the day before the install."
    }
    $skipped = @(
        if ($Before.ConfigRefused) { 'a refused config' }
        if ($Before.SinkFailing) { 'a failing sink' }
    )
    if (-not $skipped) { return $note }
    return "$note Not checked, as the agent had it before the install: $($skipped -join ', ')."
}

# Why the release installed at `$Since` is unhealthy, or $null once it has run for `$Seconds`
# without a crash, an error stop or a refused config, has the service running, and has not
# started failing its sink. Trouble in `$Before` is not held against it, except that a service that
# ran before the install must run at the end and fail fewer than `$LoopFailures` times. An agent
# that was stopped has nothing to lose.
function Test-ReleaseHealth([datetime] $Since, [int] $Seconds, [hashtable] $Before, [string] $StateFolder) {
    if ($Before.Stopped) { return $null }
    $until = (Get-Date).AddSeconds($Seconds)
    $times = @()
    do {
        $last = (Get-Date) -ge $until
        # A failure `$Before` excuses can come so late that Windows has yet to start the service again.
        if ($last -and $Before.Failing -and -not (Test-ServiceRunning) -and
            (Test-JustFailed $StateFolder) -and (Wait-ServiceRunning 90)) {
            # The service says it runs some seconds before it writes event 30.
            Start-Sleep -Seconds 15
        }
        $failure = Get-ServiceFailure $Since $StateFolder
        if ($failure -and -not $Before.Failing) { return $failure }
        if ($failure) {
            # Kept from look to look, as event 3 holds only its last time.
            $times = @(@($times) + @(Get-FailureTimes $Since $StateFolder) | Sort-Object -Unique)
            $count = Measure-Failures $times
            if ($count -ge $LoopFailures) { return "$failure, $count times since the install" }
        }
        if (-not $Before.ConfigRefused -and (Test-AgentEventSince $StateFolder 30 $Since)) {
            return 'the agent wrote event 30'
        }
        if (-not $last) { Start-Sleep -Seconds 10 }
    } until ($last)
    if (-not (Test-ServiceRunning)) {
        return "the service is not running $Seconds s after the install"
    }
    if (-not $Before.SinkFailing -and (Test-SinkFailing $StateFolder $Since)) {
        return 'the sink started failing after the install (event 10)'
    }
    return $null
}

# The state and below-minimum flag after `$RolledBack` was rolled back, from the program on disk,
# which is still the newer one until a restart when Windows Installer could not replace it.
function Get-RollbackResult([version] $RolledBack, $MinimumSafe) {
    $version = try { Get-ExeVersion } catch { Get-InstalledVersion }
    return @{
        State = if ($version -eq $RolledBack) { 'current' } else { 'rolled_back' }
        Below = [bool]($version -and $MinimumSafe -and $version -lt $MinimumSafe)
    }
}

# Runs Windows Installer on `$Msi`, waiting out another install (1618) for up to 10 minutes.
# Returns whether it finishes at the next restart (3010).
function Invoke-Msiexec([string] $Msi, [string] $Log, [string[]] $Properties = @()) {
    $until = (Get-Date).AddMinutes(10)
    do {
        $arguments = @('/i', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$Log`"") + $Properties
        $process = Start-Process msiexec.exe -ArgumentList $arguments -Wait -PassThru
        if ($process.ExitCode -ne 1618) { break }
        Start-Sleep -Seconds 15
    } while ((Get-Date) -lt $until)
    if ($process.ExitCode -notin 0, 3010) {
        $tail = if (Test-Path -LiteralPath $Log) { (Get-Content -LiteralPath $Log -Tail 20) -join "`n" } else { 'It wrote no log.' }
        throw "Windows Installer exited $($process.ExitCode) installing $(Split-Path $Msi -Leaf). The end of its log:`n$tail"
    }
    return $process.ExitCode -eq 3010
}

# The cursors and the last good config, which an older agent needs back because it refuses a
# newer cursor format.
function Get-StateFiles($Settings) {
    if (-not $Settings.StateFolder) { return @() }
    return @(
        (Join-Path $Settings.StateFolder 'cursors\cursors.json'),
        (Join-Path $Settings.StateFolder 'last-good-config.yaml'),
        (Join-Path $Settings.StateFolder 'last-good-policy.json')
    ) | Where-Object { Test-Path -LiteralPath $_ }
}

# Throws when `$File`, or a folder between the state folder and it, is a link, or the file has a
# second name. The agent's account can change the state folder, and this task copies those files
# as SYSTEM, so a link there would hand it any file on the host.
function Assert-NoLink([string] $StateFolder, [string] $File) {
    $top = [IO.Path]::GetFullPath($StateFolder).TrimEnd('\')
    $path = [IO.Path]::GetFullPath($File)
    while ($path) {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "$path is a link or junction, so the task does not read or write through it."
        }
        if ($item.LinkType -eq 'HardLink') {
            throw "$path is a hard link, so the task does not read it."
        }
        if ($path.TrimEnd('\') -eq $top) { return }
        $path = Split-Path -Parent $path
    }
    throw "$File is not inside the state folder $StateFolder."
}

# Compiles the Windows calls below, which takes seconds, so it comes before a file is opened.
function Import-FileCalls {
    if ('HyperI.OpenFile' -as [type]) { return }
    Add-Type -Namespace HyperI -Name OpenFile -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetFinalPathNameByHandleW(SafeHandle file, System.Text.StringBuilder path, uint size, uint flags);
[DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetFileInformationByHandle(SafeHandle file, [Out] uint[] information);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool MoveFileExW(string from, string to, uint flags);
'@
}

# Opens the folder `$Path`. Until the handle is closed, nothing can rename or delete the folder.
function Open-Folder([string] $Path) {
    Import-FileCalls
    # FILE_LIST_DIRECTORY, shared for reading and writing, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS.
    $handle = [HyperI.OpenFile]::CreateFileW($Path, 1, 3, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
    if ($handle.IsInvalid) { throw "Windows could not open the folder ${Path}: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())." }
    return $handle
}

# Where the open `$Handle` is, with no link in the path.
function Get-OpenPath([Runtime.InteropServices.SafeHandle] $Handle) {
    $path = New-Object Text.StringBuilder 32768
    $length = [HyperI.OpenFile]::GetFinalPathNameByHandleW($Handle, $path, $path.Capacity, 0)
    if (-not $length -or $length -ge $path.Capacity) { throw 'Windows did not say where an open file is.' }
    return $path.ToString().TrimEnd('\')
}

# Throws unless the open `$Handle` is `$Path` inside the state folder. It asks the handle, as the
# agent's account could put a link in the path and take it away again.
function Assert-OpenPath([Runtime.InteropServices.SafeHandle] $Handle, [string] $Path, [string] $StateFolder) {
    $folder = Open-Folder $StateFolder
    try { $top = Get-OpenPath $folder } finally { $folder.Dispose() }
    $below = [IO.Path]::GetFullPath($Path).Substring([IO.Path]::GetFullPath($StateFolder).TrimEnd('\').Length).TrimEnd('\')
    $at = Get-OpenPath $Handle
    if ($at -ne "$top$below") { throw "$Path led to $at through a link, so the task does not use it." }
}

# Whether the open `$Stream` is still `$File`, which the agent replaces after each batch. Throws when
# it is another file or has a second name.
function Test-OpenFile([IO.FileStream] $Stream, [string] $File, [string] $StateFolder) {
    $elsewhere = $null
    try { Assert-OpenPath $Stream.SafeFileHandle $File $StateFolder } catch { $elsewhere = $_ }
    # BY_HANDLE_FILE_INFORMATION is 13 of these, and the eleventh is the number of names.
    $information = New-Object 'uint32[]' 13
    if (-not [HyperI.OpenFile]::GetFileInformationByHandle($Stream.SafeFileHandle, $information)) {
        throw "Windows did not say which file $File is, so the task does not use it."
    }
    # A replaced file has no name and no path, so this comes before what the path says.
    if ($information[10] -eq 0) { return $false }
    if ($elsewhere) { throw $elsewhere }
    if ($information[10] -ne 1) { throw "$File is a hard link, so the task does not use it." }
    return $true
}

function Copy-StateFile([string] $File, [string] $Copy, [string] $StateFolder) {
    Import-FileCalls
    foreach ($try in 1..20) {
        Assert-NoLink $StateFolder $File
        $from = [IO.File]::Open($File, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        try {
            if (Test-OpenFile $from $File $StateFolder) {
                $to = [IO.File]::Open($Copy, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
                try { $from.CopyTo($to) } finally { $to.Dispose() }
                return
            }
        } finally {
            $from.Dispose()
        }
    }
    throw "$File was replaced each time the task opened it, so there is no copy of it to roll back to."
}

# Puts `$Copy` back as `$File`, as a new file that takes its access from the folder, so a link the
# agent's account left under either name is replaced and never written through.
function Restore-StateFile([string] $Copy, [string] $File, [string] $StateFolder) {
    $parent = Split-Path -Parent $File
    Assert-NoLink $StateFolder $parent
    # Held open, so the folder can't turn into a link while its files are replaced.
    $held = Open-Folder $parent
    try {
        Assert-OpenPath $held $parent $StateFolder
        $pending = "$File.rollback"
        [IO.File]::Delete($pending)
        $bytes = [IO.File]::ReadAllBytes($Copy)
        $stream = [IO.File]::Open($pending, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally {
            $stream.Dispose()
        }
        # MOVEFILE_REPLACE_EXISTING and MOVEFILE_WRITE_THROUGH, so a power cut leaves one file or the other.
        if (-not [HyperI.OpenFile]::MoveFileExW($pending, $File, 9)) {
            throw "Windows could not put $File back: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())."
        }
    } finally {
        $held.Dispose()
    }
}

# Waits up to `$Seconds` for the service to run, as the MSI starts it without waiting.
function Wait-ServiceRunning([int] $Seconds) {
    $until = (Get-Date).AddSeconds($Seconds)
    while (-not (Test-ServiceRunning)) {
        if ((Get-Date) -ge $until) { return $false }
        Start-Sleep -Seconds 1
    }
    return $true
}

# The release an earlier run was installing or watching when Windows ended it, or $null. Its staging
# folder is removed.
function Resolve-CutWatch {
    if (-not (Test-Path -LiteralPath $WatchFile)) { return $null }
    $text = [IO.File]::ReadAllText($WatchFile)
    [IO.File]::Delete($WatchFile)
    try {
        $watch = $text | ConvertFrom-Json
        Remove-Item -LiteralPath $watch.staging -Recurse -Force -ErrorAction SilentlyContinue
        return $watch.version
    } catch {
        # A power cut can leave the file empty.
        return 'a release'
    }
}

if ($Unregister) {
    Remove-Registration
    exit 0
}
if ($Undo) {
    Undo-Registration
    exit 0
}
if ($Register) {
    Register-UpdateTask
    exit 0
}

$staging = $null
$watching = $false
$locks = New-Object Collections.ArrayList
try {
    $settings = Get-UpdateSettings
    $cut = Resolve-CutWatch
    if ($cut) {
        Write-AgentEvent 40 'Error' "An earlier run of the update task ended before it had watched $cut for $($settings.HealthWindowSeconds) s, as a restart of Windows does, so nothing rolls $cut back."
    }
    $staging = New-StagingDirectory
    $release = Read-SignedFeed $settings.Feed (Join-Path $staging 'latest') $settings $locks
    $expires = ConvertFrom-UtcTime (Get-FeedField $release 'expires') 'expires at'
    if ($expires -le [DateTimeOffset]::UtcNow) {
        throw "feed.json expired at $($expires.ToString('u'))."
    }
    $wanted = [version](Get-FeedField $release 'version')
    $installed = Get-InstalledVersion
    if ($installed -and $wanted -lt $installed) {
        throw "feed.json offers $wanted, which is older than the installed $installed."
    }
    $minimumSafe = $null
    $minimumText = Get-OptionalField $release 'minimum_safe'
    if ($minimumText -and -not [version]::TryParse([string]$minimumText, [ref] $minimumSafe)) {
        throw "feed.json has minimum_safe $minimumText, which is not a version."
    }
    $below = [bool]($installed -and $minimumSafe -and $installed -lt $minimumSafe)
    if ($below) {
        Write-AgentEvent 43 'Warning' "The installed agent $installed is below the minimum safe version $minimumSafe on its channel."
    }
    $rolledBack = Get-PreviousRollback
    if ($installed -and $wanted -eq $installed) {
        Write-UpdateStatus 'current' $wanted $minimumSafe $below $null
        Write-Output "Up to date: $installed installed, the feed has $wanted."
        exit 0
    }
    $hold = Get-OptionalField $release 'hold'
    if ($hold) {
        Write-UpdateStatus 'held' $wanted $minimumSafe $below $rolledBack
        Write-AgentEvent 42 'Warning' "The release $wanted is held, so it was not installed: $hold"
        exit 0
    }
    if ($rolledBack -and $rolledBack -eq $wanted) {
        $now = Get-RollbackResult $wanted $minimumSafe
        Write-UpdateStatus $now.State $wanted $minimumSafe $now.Below $rolledBack
        Write-Output "Skipped: $wanted was rolled back on this host, and the feed names no other release."
        exit 0
    }
    if (-not $below) {
        $bucket = Get-RingBucket $settings
        $percent = Get-RolloutPercent $release
        if ($bucket -ge $percent) {
            Write-UpdateStatus 'waiting' $wanted $minimumSafe $below $null
            Write-Output "Waiting: $wanted is offered to $percent% of hosts, and this host's bucket is $bucket."
            exit 0
        }
    }

    $msi = Get-ReleaseMsi $settings.Feed $release (Join-Path $staging 'latest') $locks
    # The release to go back to, checked as the new one was, except that its feed may have
    # expired. Without it the update still goes ahead, and an unhealthy release stays.
    $previous = $null
    $previousNote = ''
    if ($installed) {
        try {
            $previousBase = Get-ReleaseBase $settings.Feed $installed
            $previousFeed = Read-SignedFeed $previousBase (Join-Path $staging 'previous') $settings $locks
            if ([version](Get-FeedField $previousFeed 'version') -ne $installed) {
                throw "its feed names $(Get-FeedField $previousFeed 'version'), not $installed"
            }
            $previous = @{
                Release = $previousFeed
                Msi = Get-ReleaseMsi $previousBase $previousFeed (Join-Path $staging 'previous') $locks
            }
        } catch {
            $previousNote = " The installed $installed could not be fetched to go back to, so there is no rollback: $($_.Exception.Message)"
        }
    }
    $snapshot = Join-Path $staging 'snapshot'
    New-Item -ItemType Directory -Force $snapshot | Out-Null
    $saved = @{}
    foreach ($file in Get-StateFiles $settings) {
        $copy = Join-Path $snapshot (Split-Path $file -Leaf)
        Copy-StateFile $file $copy $settings.StateFolder
        $saved[$file] = $copy
    }
    $before = Get-Trouble $settings.StateFolder

    Write-JsonFile $WatchFile @{ version = [string]$wanted; staging = $staging }
    $watching = $true
    $since = Get-Date
    $atRestart = Invoke-Msiexec $msi (Join-Path $staging 'msiexec.log')
    $unhealthy = Test-ReleaseHealth $since $settings.HealthWindowSeconds $before $settings.StateFolder
    if (-not $unhealthy) {
        Write-UpdateStatus 'current' $wanted $minimumSafe ([bool]($minimumSafe -and $wanted -lt $minimumSafe)) $null
        $note = Get-CheckNote $before
        if ($atRestart) { $note += ' Windows finishes the install at the next restart, and nothing watches the release after it.' }
        Write-AgentEvent 41 'Information' "Installed $wanted over $installed.$note$previousNote"
        Write-Output "Installed $wanted over $installed."
        exit 0
    }
    if (-not $previous) {
        Write-UpdateStatus 'current' $wanted $minimumSafe ([bool]($minimumSafe -and $wanted -lt $minimumSafe)) $null
        throw "$wanted is unhealthy: $unhealthy.$previousNote"
    }
    try {
        # A restart Windows still owes a crash would start the agent part way through the restore.
        if (-not (Test-ServiceRunning) -and (Test-JustFailed $settings.StateFolder)) { [void](Wait-ServiceRunning 90) }
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        foreach ($file in $saved.Keys) { Restore-StateFile $saved[$file] $file $settings.StateFolder }
        Assert-MsiHash $previous.Msi $previous.Release
        # REINSTALLMODE replaces the newer exe, for an MSI that does not set it itself.
        $atRestart = Invoke-Msiexec $previous.Msi (Join-Path $staging 'rollback.log') @('ALLOWDOWNGRADE=1', 'REINSTALLMODE=amus')
        $exe = Get-ExeVersion
        if ($exe -ne $installed -and -not $atRestart) { throw "Windows Installer finished and left the program at $exe" }
        if (-not (Wait-ServiceRunning 60)) {
            if ($exe -eq $installed) { throw "$installed is back and its service does not run" }
            Start-Service $ServiceName -ErrorAction SilentlyContinue
        }
    } catch {
        $failure = $_.Exception.Message
        # The stop above leaves the service down for good when nothing after it starts it.
        Start-Service $ServiceName -ErrorAction SilentlyContinue
        $now = Get-RollbackResult $wanted $minimumSafe
        Write-UpdateStatus $now.State $wanted $minimumSafe $now.Below $wanted
        throw "$wanted is unhealthy ($unhealthy), and putting $installed back failed: $failure"
    }
    $now = Get-RollbackResult $wanted $minimumSafe
    Write-UpdateStatus $now.State $wanted $minimumSafe $now.Below $wanted
    $note = if ($atRestart) { ' Windows finishes it at the next restart.' } else { '' }
    Write-AgentEvent 44 'Warning' "Rolled $wanted back to $installed, because $unhealthy.$note $wanted is skipped until the feed names another release."
    Write-Output "Rolled $wanted back to $installed."
} catch {
    # A scheduled task's output goes nowhere, so a refusal or failure is written where an
    # admin looks, under event id 40.
    Write-AgentEvent 40 'Error' "The update task stopped: $($_.Exception.Message)"
    throw
} finally {
    foreach ($lock in $locks) { $lock.Dispose() }
    if ($staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
    # One an earlier run left is told by the next run that can read the settings.
    if ($watching) { [IO.File]::Delete($WatchFile) }
    # Registration leaves a running task alone, so one an older release registered is changed here,
    # last, where being ended by the change loses nothing.
    try {
        $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($task) { Enable-TaskOnBattery $task }
    } catch {
        Write-Output "The task still needs mains power: $($_.Exception.Message)"
    }
}
