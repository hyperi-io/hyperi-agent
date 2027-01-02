# Project:   hyperi-agent
# File:      installer/Set-ChannelAccess.ps1
# Purpose:   Grants the agent's account read on Event Log channels a default host denies it, and enables the ones it ships off
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

#Requires -Version 5.1

<#
.SYNOPSIS
Adds, or removes, read access for the agent's service account on the channels it reads that
Event Log Readers cannot.

.DESCRIPTION
SMBClient/Operational, SMBServer/Audit and IIS-Configuration/Operational grant read to
Administrators alone on a default host.
A domain controller has no local Event Log Readers group, so Security is added there. -Grant
appends one read entry for the account to each channel's access string, keeping the original in
the registry the first time. -Revoke puts the original back when the string is still the one
-Grant wrote, and otherwise removes only the agent's entry, keeping a site's later change. A
channel the host does not have is passed over.

-Grant also enables DriverFrameworks-UserMode, LSA, TaskScheduler and IIS-Configuration
Operational, which Windows ships off. The edge-integration-windows WEF client GPO turns the first two on.
-Revoke disables only the ones -Grant enabled. -Tidy puts back, in the same way, a channel an
earlier version changed and this one leaves alone. The MSI runs it once an upgrade can't fail, as the
earlier version still reads that channel if it comes back.

.PARAMETER Sid
The service account's SID. The installed service's own unless it's given.
#>
[CmdletBinding()]
param(
    [string] $Sid = ([Security.Principal.NTAccount] 'NT SERVICE\HyperIAgent').Translate([Security.Principal.SecurityIdentifier]).Value,
    [switch] $Grant,
    [switch] $Tidy,
    [switch] $Revoke
)

$ErrorActionPreference = 'Stop'
$Saved = 'HKLM:\SOFTWARE\HyperI\Agent\ChannelAccess'
$Entry = "(A;;0x1;;;$Sid)"
$Enabled = 'HKLM:\SOFTWARE\HyperI\Agent\ChannelEnabled'
$ShippedOff = @('Microsoft-Windows-DriverFrameworks-UserMode/Operational', 'Microsoft-Windows-LSA/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-IIS-Configuration/Operational')

function Channels {
    $names = @('Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-SMBServer/Audit', 'Microsoft-IIS-Configuration/Operational')
    if (-not (Get-LocalGroup -SID 'S-1-5-32-573' -ErrorAction SilentlyContinue)) {
        $names += 'Security'
    }
    $names
}

function Log([string] $name) {
    # Any error but a channel the host doesn't have stops this channel alone.
    try { Get-WinEvent -ListLog $name -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingLogsFound*') { throw } }
}

# The entry goes at the end of the access list, before any audit part.
function WithEntry([string] $sddl) {
    $audit = $sddl.IndexOf('S:')
    if ($audit -lt 0) { return $sddl + $Entry }
    $sddl.Insert($audit, $Entry)
}

function SetAccess($log, [string] $sddl) {
    $log.SecurityDescriptor = $sddl
    $log.SaveChanges()
}

# Runs `$change` for each channel, so one Windows won't change leaves the rest their turn.
function ForEachChannel([string[]] $names, [scriptblock] $change) {
    foreach ($name in $names) {
        try {
            & $change $name
        } catch {
            Write-Host "$name was not changed: $($_.Exception.Message)"
        }
    }
}

# The names saved under a registry key, less the ones to leave out.
function SavedNames([string] $key, [string[]] $except) {
    $item = Get-Item -Path $key -ErrorAction SilentlyContinue
    if ($item) { $item.GetValueNames() | Where-Object { $except -notcontains $_ } }
}

function RestoreAccess([string[]] $except) {
    ForEachChannel (SavedNames $Saved $except) {
        param($name)
        $log = Log $name
        if ($log) {
            $original = Get-ItemPropertyValue -Path $Saved -Name $name
            $current = $log.SecurityDescriptor
            $restored = if ($current -eq (WithEntry $original)) { $original } else { $current.Replace($Entry, '') }
            if ($restored -ne $current) {
                SetAccess $log $restored
                Write-Host "restored access on $name"
            }
        }
        # Not reached for a channel that failed, so its original is there for the next run.
        Remove-ItemProperty -Path $Saved -Name $name
    }
}

function TurnOff([string[]] $except) {
    ForEachChannel (SavedNames $Enabled $except) {
        param($name)
        $log = Log $name
        if ($log -and $log.IsEnabled) {
            $log.IsEnabled = $false
            $log.SaveChanges()
            Write-Host "disabled $name"
        }
        Remove-ItemProperty -Path $Enabled -Name $name
    }
}

if (@($Grant, $Tidy, $Revoke | Where-Object { $_ }).Count -ne 1) { throw 'give one of -Grant, -Tidy or -Revoke' }

if ($Tidy) {
    RestoreAccess (Channels)
    TurnOff $ShippedOff
}

if ($Grant) {
    # New-Item -Force on a registry key that exists empties it, which would lose the originals.
    if (-not (Test-Path $Saved)) { New-Item -Path $Saved -Force | Out-Null }
    ForEachChannel (Channels) {
        param($name)
        $log = Log $name
        if (-not $log) { return }
        $sddl = $log.SecurityDescriptor
        if ($sddl.Contains($Entry)) { return }
        if ($null -eq (Get-ItemProperty -Path $Saved -Name $name -ErrorAction SilentlyContinue)) {
            New-ItemProperty -Path $Saved -Name $name -Value $sddl -PropertyType String | Out-Null
        }
        SetAccess $log (WithEntry $sddl)
        Write-Host "granted read on $name"
    }
    if (-not (Test-Path $Enabled)) { New-Item -Path $Enabled -Force | Out-Null }
    ForEachChannel $ShippedOff {
        param($name)
        $log = Log $name
        if (-not $log -or $log.IsEnabled) { return }
        # Recorded first, so a run that is cut short still has it turned off again.
        New-ItemProperty -Path $Enabled -Name $name -Value 1 -PropertyType DWord -Force | Out-Null
        $log.IsEnabled = $true
        $log.SaveChanges()
        Write-Host "enabled $name"
    }
}

if ($Revoke) {
    # Access goes back while each channel is still enabled, as it was when -Grant set it.
    RestoreAccess @()
    TurnOff @()
    # The keys above them, which the agent's scripts alone make, go too once nothing is in them.
    foreach ($key in $Saved, $Enabled, 'HKLM:\SOFTWARE\HyperI\Agent', 'HKLM:\SOFTWARE\HyperI') {
        $item = Get-Item -Path $key -ErrorAction SilentlyContinue
        if ($item -and $item.SubKeyCount -eq 0 -and $item.ValueCount -eq 0) {
            Remove-Item -Path $key -Force
        }
    }
}
