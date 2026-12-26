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
the config folder, applicationHost.config and each log folder that config names, and records each
path in the registry. A site added later in one of those folders takes the entry from it. -Revoke
removes the account's entry from every path recorded.

A host without IIS is left alone. A log folder that is a drive's top folder or a network path gets
no entry, and is named in the output.

.PARAMETER Sid
The service account's SID.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Sid,
    [switch] $Grant,
    [switch] $Revoke
)

$ErrorActionPreference = 'Stop'
$Saved = 'HKLM:\SOFTWARE\HyperI\Agent\IisAccess'
$Icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'

# The folders an applicationHost.config names for its logs, each once.
function Get-LogFolders([xml] $Config) {
    $nodes = $Config.SelectNodes('/configuration/system.applicationHost/sites//logFile[@directory] | /configuration/system.applicationHost/log/centralW3CLogFile[@directory]')
    $folders = foreach ($node in $nodes) {
        [Environment]::ExpandEnvironmentVariables($node.GetAttribute('directory')).Replace('/', '\').TrimEnd('\')
    }
    return @($folders | Where-Object { $_ } | Sort-Object -Unique)
}

# Why `$Folder` gets no entry, or '' when it does. An entry on C:\ would open the whole drive.
function Get-Refusal([string] $Folder) {
    if ($Folder -notmatch '^[A-Za-z]:') { return 'is not a path on a local drive' }
    if ($Folder -match '^[A-Za-z]:$') { return 'is the top of a drive' }
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return 'does not exist yet' }
    return ''
}

function Invoke-Icacls([string[]] $Arguments) {
    $said = & $Icacls @Arguments 2>&1
    if ($LASTEXITCODE) { throw "icacls exited $LASTEXITCODE on $($Arguments[0]): $($said | Select-Object -Last 2)" }
}

if ($Grant -eq $Revoke) { throw 'give one of -Grant or -Revoke' }

if ($Grant) {
    $folder = Join-Path $env:SystemRoot 'System32\inetsrv\config'
    $file = Join-Path $folder 'applicationHost.config'
    if (-not (Test-Path -LiteralPath $file)) {
        Write-Host 'IIS is not installed, so there is nothing to grant.'
        exit 0
    }
    $entries = @(
        @{ path = $folder; right = '(RX)' },
        @{ path = $file; right = '(R)' }
    )
    foreach ($log in Get-LogFolders ([IO.File]::ReadAllText($file))) {
        $why = Get-Refusal $log
        if ($why) { Write-Host "no access was granted on $log, as it $why" } else { $entries += @{ path = $log; right = '(OI)(CI)(RX)' } }
    }
    if (-not (Test-Path $Saved)) { New-Item -Path $Saved -Force | Out-Null }
    foreach ($entry in $entries) {
        New-ItemProperty -Path $Saved -Name $entry.path -Value 1 -PropertyType DWord -Force | Out-Null
        try {
            Invoke-Icacls @($entry.path, '/grant:r', "*${Sid}:$($entry.right)")
            # HTTP.sys closes each site's folder to what is above it, so those there now are opened too.
            if ($entry.right -like '(OI)*') {
                foreach ($site in Get-ChildItem -LiteralPath $entry.path -Directory -Filter 'W3SVC*') {
                    Invoke-Icacls @($site.FullName, '/grant:r', "*${Sid}:$($entry.right)")
                }
            }
            Write-Host "granted read on $($entry.path)"
        } catch {
            Write-Host $_.Exception.Message
        }
    }
}

if ($Revoke) {
    $key = Get-Item -Path $Saved -ErrorAction SilentlyContinue
    if (-not $key) { exit 0 }
    foreach ($path in $key.GetValueNames()) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        try {
            Invoke-Icacls @($path, '/remove:g', "*$Sid")
            foreach ($site in Get-ChildItem -LiteralPath $path -Directory -Filter 'W3SVC*' -ErrorAction SilentlyContinue) {
                Invoke-Icacls @($site.FullName, '/remove:g', "*$Sid")
            }
            Write-Host "removed the entry on $path"
        } catch {
            Write-Host $_.Exception.Message
        }
    }
    Remove-Item -Path $Saved -Recurse -Force
}
