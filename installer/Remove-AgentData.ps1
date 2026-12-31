# Project:   hyperi-agent
# File:      installer/Remove-AgentData.ps1
# Purpose:   Removes the config, state, logs and account profile when the agent is uninstalled
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

#Requires -Version 5.1

<#
.SYNOPSIS
Removes what the agent and its site put under the data folder, bar records that may not have been sent.

.DESCRIPTION
The MSI runs it on a full uninstall, once the service is gone, and never on an upgrade. The disk
queue's files and the records a receiver turned down stay, and the MSI log names them. A link is
removed and never followed, as the agent's own account can write to the state folder and this runs
as SYSTEM.

.PARAMETER State
The state folder, inside the data folder unless the install moved it.

.PARAMETER Sid
The service account's SID, for the profile Windows made it.

.PARAMETER Purge
1 removes the records that may not have been sent too.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Data,
    [Parameter(Mandatory)] [string] $State,
    [Parameter(Mandatory)] [string] $Sid,
    [AllowEmptyString()] [string] $Purge = ''
)

$ErrorActionPreference = 'Stop'
$Data = [IO.Path]::GetFullPath($Data).TrimEnd('\')
$State = [IO.Path]::GetFullPath($State).TrimEnd('\')
$script:kept = @()

function IsUnsent([IO.FileInfo] $file) {
    if ($Purge.Trim() -eq '1' -or $file.Length -eq 0) { return $false }
    $isQueued = $file.Extension -eq '.q' -and $file.FullName.StartsWith("$State\spool\", 'OrdinalIgnoreCase')
    $isQueued -or ($file.DirectoryName -eq $State -and $file.Name -like 'rejects.ndjson*')
}

function IsLink($item) { [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint) }

function Clear-Folder([IO.DirectoryInfo] $folder) {
    foreach ($item in $folder.GetFileSystemInfos()) {
        try {
            if (IsLink $item) {
                $item.Delete()
            } elseif ($item -is [IO.DirectoryInfo]) {
                Clear-Folder $item
                if ($item.GetFileSystemInfos().Count -eq 0) { $item.Delete() }
            } elseif (IsUnsent $item) {
                $script:kept += $item.FullName
            } else {
                $item.Attributes = 'Normal'
                $item.Delete()
            }
        } catch {
            Write-Host "$($item.FullName) was not removed: $($_.Exception.Message)"
        }
    }
}

foreach ($path in @($State, $Data) | Select-Object -Unique) {
    $folder = New-Object IO.DirectoryInfo $path
    if ($folder.Exists -and -not (IsLink $folder)) { Clear-Folder $folder }
}
foreach ($path in $State, $Data, (Split-Path $Data)) {
    # Not empty when something is kept, or another HyperI product is here.
    try { [IO.Directory]::Delete($path) } catch { Write-Verbose $_.Exception.Message }
}
if ($script:kept.Count) {
    Write-Host "$($script:kept.Count) file(s) may hold records that weren't sent, so they stay: $($script:kept -join ', ')"
}
try {
    Get-CimInstance Win32_UserProfile -Filter "SID='$Sid'" | Remove-CimInstance
} catch {
    Write-Host "the service account's profile was not removed: $($_.Exception.Message)"
}
exit 0
