# Project:   hyperi-agent
# File:      installer/Set-IisAccess.ps1
# Purpose:   Lets the agent's account read IIS's config and site logs
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

#Requires -Version 5.1

<#
.SYNOPSIS
Grants the agent's account read access to IIS's config and log folders, or takes it back.

.DESCRIPTION
Windows opens both to SYSTEM and Administrators alone. -Grant adds a read entry for the account to
the config folder, applicationHost.config, each log folder that config names and the site folders
in it, and records each path in the registry. A path where the account has an entry already is left
as it is. A site added later in one of those folders takes the entry from it. -Revoke removes the
account's entry from every path recorded, and -Undo from those the last -Grant added, for an
install that failed.

A host without IIS is left alone. A log folder that is a drive's top folder, a network path or
reached through a link gets no entry, and is named in the output.

.PARAMETER Sid
The service account's SID.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Sid,
    [switch] $Grant,
    [switch] $Revoke,
    [switch] $Undo
)

$ErrorActionPreference = 'Stop'
$Saved = 'SOFTWARE\HyperI\Agent\IisAccess'
$Icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
# What is recorded for a path the last -Grant added, and for one an earlier -Grant did.
$Added = 2
$Kept = 1

# The folders an applicationHost.config names for its logs, each once.
function Get-LogFolders([xml] $Config) {
    $nodes = $Config.SelectNodes('/configuration/system.applicationHost/sites//logFile[@directory] | /configuration/system.applicationHost/log/centralW3CLogFile[@directory]')
    $named = @($nodes | ForEach-Object { $_.GetAttribute('directory') })
    # Where a site logs when neither it nor the defaults name a folder.
    if (-not $Config.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile[@directory]')) {
        $named += '%SystemDrive%\inetpub\logs\LogFiles'
    }
    $folders = foreach ($name in $named) {
        $folder = [Environment]::ExpandEnvironmentVariables($name).Trim().Replace('/', '\')
        # `C:\.` and `C:\logs\..` are the top of the drive too.
        if ($folder -match '^[A-Za-z]:\\') { try { $folder = [IO.Path]::GetFullPath($folder) } catch { $folder = '' } }
        $folder.TrimEnd('\')
    }
    return @($folders | Where-Object { $_ } | Sort-Object -Unique)
}

function Test-Link([string] $Path) {
    return [bool]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)
}

# Why `$Folder` gets no entry, or '' when it does. An entry on C:\ would open the whole drive, and
# one made through a link opens a folder that whoever made the link chose.
function Get-Refusal([string] $Folder) {
    if ($Folder -notmatch '^[A-Za-z]:(\\|$)') { return 'is not a path on a local drive' }
    if ($Folder -match '^[A-Za-z]:$') { return 'is the top of a drive' }
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return 'does not exist yet' }
    for ($path = $Folder; $path; $path = [IO.Path]::GetDirectoryName($path)) {
        if (Test-Link $path) { return "is reached through the link $path" }
    }
    return ''
}

# The folders HTTP.sys made in `$Folder`, one a site.
function Get-SiteFolders([string] $Folder) {
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Folder -Directory -Filter 'W3SVC*' | Where-Object { -not (Test-Link $_.FullName) } | ForEach-Object { $_.FullName })
}

function Invoke-Icacls([string[]] $Arguments) {
    # 'Stop' would throw on icacls's first line of stderr, before its exit code is known.
    $ErrorActionPreference = 'Continue'
    # /L changes a link put there since the check, never what it leads to.
    $said = & $Icacls @Arguments '/L' 2>&1
    if ($LASTEXITCODE) { throw "icacls exited $LASTEXITCODE on $($Arguments[0]): $($said | Select-Object -Last 2)" }
}

# Whether the account has an entry of its own on `$Path`.
function Test-Entry([string] $Path) {
    $rules = (Get-Acl -LiteralPath $Path).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])
    return [bool]($rules | Where-Object { $_.IdentityReference.Value -eq $Sid -and $_.AccessControlType -eq 'Allow' })
}

function Add-Entry($Key, [string] $Path, [string] $Right) {
    try {
        if (Test-Entry $Path) { return }
        # Recorded first, so a grant that is cut short is still taken back.
        $Key.SetValue($Path, $Added, 'DWord')
        Invoke-Icacls @($Path, '/grant', "*${Sid}:$Right")
        Write-Host "granted read on $Path"
    } catch {
        Write-Host "no access was granted on ${Path}: $($_.Exception.Message)"
    }
}

# Takes back each entry `$Key` records, or with `$LastOnly` those the last -Grant added. The record
# of a path that fails stays for the next try.
function Remove-Entries($Key, [bool] $LastOnly) {
    foreach ($path in $Key.GetValueNames()) {
        if ($LastOnly -and $Key.GetValue($path) -ne $Added) { continue }
        $failed = $false
        # A site added since the grant copied the entry into its own folder.
        foreach ($each in @(@($path) + (Get-SiteFolders $path))) {
            if (-not (Test-Path -LiteralPath $each)) { continue }
            try {
                Invoke-Icacls @($each, '/remove:g', "*$Sid")
                Write-Host "removed the entry on $each"
            } catch {
                $failed = $true
                Write-Host $_.Exception.Message
            }
        }
        if (-not $failed) { $Key.DeleteValue($path) }
    }
}

if (@($Grant, $Revoke, $Undo | Where-Object { $_ }).Count -ne 1) { throw 'give one of -Grant, -Revoke or -Undo' }

$machine = [Microsoft.Win32.Registry]::LocalMachine
if ($Grant) {
    $folder = Join-Path $env:SystemRoot 'System32\inetsrv\config'
    $file = Join-Path $folder 'applicationHost.config'
    if (-not (Test-Path -LiteralPath $file)) {
        Write-Host 'IIS is not installed, so there is nothing to grant.'
        exit 0
    }
    $key = $machine.CreateSubKey($Saved)
    foreach ($path in $key.GetValueNames()) { $key.SetValue($path, $Kept, 'DWord') }
    Add-Entry $key $folder '(RX)'
    Add-Entry $key $file '(R)'
    foreach ($log in Get-LogFolders ([IO.File]::ReadAllText($file))) {
        $why = Get-Refusal $log
        if ($why) {
            Write-Host "no access was granted on $log, as it $why"
            continue
        }
        # A site's folder keeps the entries it was made with, so those there now need their own.
        foreach ($each in @(@($log) + (Get-SiteFolders $log))) { Add-Entry $key $each '(OI)(CI)(RX)' }
    }
    $key.Dispose()
    exit 0
}

$key = $machine.OpenSubKey($Saved, $true)
if (-not $key) { exit 0 }
Remove-Entries $key $Undo.IsPresent
$left = $key.ValueCount
$key.Dispose()
if (-not $left) { $machine.DeleteSubKey($Saved, $false) }
