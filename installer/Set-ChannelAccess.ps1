# Project:   hyperi-agent
# File:      installer/Set-ChannelAccess.ps1
# Purpose:   Grants the agent's account read on Event Log channels a default host denies it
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
CAPI2/Operational, SMBClient/Operational and IIS-Configuration/Operational grant read to
Administrators alone on a default host.
A domain controller has no local Event Log Readers group, so Security is added there. -Grant
appends one read entry for the account to each channel's access string, keeping the original in
the registry the first time. -Revoke puts the original back when the string is still the one
-Grant wrote, and otherwise removes only the agent's entry, keeping a site's later change. A
channel the host does not have is passed over.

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
$Saved = 'HKLM:\SOFTWARE\HyperI\Agent\ChannelAccess'
$Entry = "(A;;0x1;;;$Sid)"

function Channels {
    $names = @('Microsoft-Windows-CAPI2/Operational', 'Microsoft-Windows-SMBClient/Operational', 'Microsoft-IIS-Configuration/Operational')
    if (-not (Get-LocalGroup -SID 'S-1-5-32-573' -ErrorAction SilentlyContinue)) {
        $names += 'Security'
    }
    $names
}

function Log([string] $name) {
    Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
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

if ($Grant -eq $Revoke) { throw 'give one of -Grant or -Revoke' }

if ($Grant) {
    # New-Item -Force on a registry key that exists empties it, which would lose the originals.
    if (-not (Test-Path $Saved)) { New-Item -Path $Saved -Force | Out-Null }
    foreach ($name in Channels) {
        $log = Log $name
        if (-not $log) { continue }
        $sddl = $log.SecurityDescriptor
        if ($sddl.Contains($Entry)) { continue }
        if ($null -eq (Get-ItemProperty -Path $Saved -Name $name -ErrorAction SilentlyContinue)) {
            New-ItemProperty -Path $Saved -Name $name -Value $sddl -PropertyType String | Out-Null
        }
        SetAccess $log (WithEntry $sddl)
        Write-Host "granted read on $name"
    }
}

if ($Revoke) {
    $values = Get-ItemProperty -Path $Saved -ErrorAction SilentlyContinue
    if (-not $values) { return }
    foreach ($property in $values.PSObject.Properties) {
        if ($property.Name -like 'PS*') { continue }
        $log = Log $property.Name
        if ($log) {
            $current = $log.SecurityDescriptor
            $restored = if ($current -eq (WithEntry $property.Value)) {
                $property.Value
            } else {
                $current.Replace($Entry, '')
            }
            if ($restored -ne $current) {
                SetAccess $log $restored
                Write-Host "restored access on $($property.Name)"
            }
        }
    }
    Remove-Item -Path $Saved -Recurse -Force
    # The keys above it, which only this script makes, go too once nothing else is in them.
    foreach ($key in 'HKLM:\SOFTWARE\HyperI\Agent', 'HKLM:\SOFTWARE\HyperI') {
        $item = Get-Item -Path $key -ErrorAction SilentlyContinue
        if ($item -and $item.SubKeyCount -eq 0 -and $item.ValueCount -eq 0) {
            Remove-Item -Path $key -Force
        }
    }
}
