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
The MSI runs it on a full uninstall, once nothing can fail and bring the agent back, and never on an
upgrade. Files that may hold the only copy of a record stay, for administrators alone: the disk
queue, what a receiver turned down and a file sink's `.ndjson` output. The MSI log names them. A link is
removed and never followed, as the agent's own account can write to the state folder and this runs
as SYSTEM.

.PARAMETER Sid
The service account's SID, for the profile Windows made it.

.PARAMETER Purge
1 removes the records that may not have been sent too.

.PARAMETER Copy
Says this is the MSI's copy, left in the install folder, so both go last.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Data,
    [Parameter(Mandatory)] [string] $Sid,
    [AllowEmptyString()] [string] $Purge = '',
    [switch] $Copy
)

$ErrorActionPreference = 'Stop'
$Data = [IO.Path]::GetFullPath($Data).TrimEnd('\')
$State = "$Data\state"
$script:kept = @()

function IsUnsent([IO.FileInfo] $file) {
    if ($Purge.Trim() -eq '1' -or $file.Length -eq 0) { return $false }
    $file.Extension -eq '.q' -or $file.Name -like '*.ndjson*'
}

function IsLink($item) { [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint) }

# The link that $folder is or is under, where there is one.
function LinkAbove([IO.DirectoryInfo] $folder) {
    for (; $folder; $folder = $folder.Parent) {
        if ($folder.Exists -and (IsLink $folder)) { return $folder.FullName }
    }
}

# Takes the service account's access away, from the files inside as well.
function Close-Folder([string] $path) {
    $access = [IO.Directory]::GetAccessControl($path)
    $access.PurgeAccessRules((New-Object Security.Principal.SecurityIdentifier $Sid))
    [IO.Directory]::SetAccessControl($path, $access)
}

# The folder an open file is in, with no link in the path.
function FolderOf([IO.FileStream] $file) {
    if (-not ('HyperI.DataFile' -as [type])) {
        Add-Type -Namespace HyperI -Name DataFile -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetFinalPathNameByHandleW(SafeHandle file, System.Text.StringBuilder path, uint size, uint flags);
'@
    }
    $path = New-Object Text.StringBuilder 32768
    if (-not [HyperI.DataFile]::GetFinalPathNameByHandleW($file.SafeFileHandle, $path, $path.Capacity, 0)) {
        throw 'Windows did not say where an open file is'
    }
    $path.ToString(0, $path.ToString().LastIndexOf('\'))
}

# Empties a folder, which has to be at $real where that is given. Windows doesn't rename a folder
# with an open file in it or turn it into a link, so the service's account can't send this elsewhere.
function Clear-Folder([IO.DirectoryInfo] $folder, [string] $real = '') {
    $name = [IO.Path]::GetRandomFileName()
    $held = [IO.File]::Create("$($folder.FullName)\$name", 1, [IO.FileOptions]::DeleteOnClose)
    try {
        $at = FolderOf $held
        if ($real -and $at -ne $real) { throw "it led to $at through a link" }
        foreach ($item in $folder.GetFileSystemInfos()) {
            if ($item.Name -eq $name) { continue }
            try {
                if (IsLink $item) {
                    $item.Delete()
                } elseif ($item -is [IO.DirectoryInfo]) {
                    Clear-Folder $item "$at\$($item.Name)"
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
    } finally {
        $held.Dispose()
    }
}

$folder = New-Object IO.DirectoryInfo $Data
if ($folder.Exists) {
    $link = LinkAbove $folder
    if ($link) {
        Write-Host "$Data stays, as $link is a link"
    } else {
        try { Clear-Folder $folder } catch { Write-Host "$Data was not removed: $($_.Exception.Message)" }
    }
}
foreach ($path in $State, $Data, (Split-Path $Data)) {
    if (LinkAbove $path) { continue }
    # Not empty when something is kept, or another HyperI product is here.
    try { [IO.Directory]::Delete($path) } catch { Write-Verbose $_.Exception.Message }
}
if ($script:kept.Count) {
    foreach ($path in $State, $Data) {
        if (-not [IO.Directory]::Exists($path) -or (LinkAbove $path)) { continue }
        try { Close-Folder $path } catch { Write-Host "$path still lets the service account in: $($_.Exception.Message)" }
    }
    Write-Host "$($script:kept.Count) file(s) may hold records that weren't sent, so they stay: $($script:kept -join ', ')"
}
# Once the service has run, Windows keeps its account's profile loaded until a restart.
try {
    $account = Get-CimInstance Win32_UserProfile -Filter "SID='$Sid'"
    if ($account.Loaded) {
        Write-Host "$($account.LocalPath) stays: Windows uses the service account's profile until it restarts"
    } elseif ($account) {
        Remove-CimInstance $account
    }
} catch {
    Write-Host "the service account's profile was not removed: $($_.Exception.Message)"
}
# Windows keeps the update task's folder when the task goes.
try {
    $tasks = New-Object -ComObject Schedule.Service
    $tasks.Connect()
    $own = $tasks.GetFolder('\HyperI')
    if ($own.GetTasks(1).Count + $own.GetFolders(0).Count -eq 0) { $tasks.GetFolder('\').DeleteFolder('HyperI', 0) }
} catch { Write-Verbose $_.Exception.Message }
if ($Copy) {
    [IO.File]::Delete($PSCommandPath)
    foreach ($path in $PSScriptRoot, (Split-Path $PSScriptRoot)) {
        try { [IO.Directory]::Delete($path) } catch { Write-Verbose $_.Exception.Message }
    }
}
exit 0
