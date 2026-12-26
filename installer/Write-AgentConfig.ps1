# Project:   hyperi-agent
# File:      installer/Write-AgentConfig.ps1
# Purpose:   Writes a minimal agent.yaml from the MSI's ENDPOINT and TOKENFILE
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

#Requires -Version 5.1

<#
.SYNOPSIS
Writes an agent.yaml that ships the default Event Log selection to one HTTPS intake.

.DESCRIPTION
An existing file is left as it is, so an upgrade or repair keeps the site's config. The agent
refuses a link and a file that another account owns, which any user can leave there before the first
install, so either is renamed and a new file written. The endpoint must be https, or http to a loopback
address, as the agent accepts. The token is named by file and never written into the config, as an
MSI property lands in the install log.

.PARAMETER Path
The agent.yaml to write.

.PARAMETER Endpoint
The intake URL.

.PARAMETER TokenFile
An absolute path to a file holding a bearer token. Empty for no credentials.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Path,
    [Parameter(Mandatory)] [string] $Endpoint,
    [string] $TokenFile = ''
)

$ErrorActionPreference = 'Stop'

# A single-quoted YAML scalar, in which only the quote itself is escaped.
function Quoted([string] $value) { "'" + $value.Replace("'", "''") + "'" }

# SYSTEM, Administrators, TrustedInstaller and the service's own account.
$Trusted = @(
    'S-1-5-18', 'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
    'S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915'
)
$why = ''
$found = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
if ($found) {
    if ($found.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        # Its owner would be that of the file it leads to.
        $why = 'was a link'
    } elseif ($found.PSIsContainer) {
        $why = 'was a folder'
    } else {
        $owner = $null
        try {
            $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        } catch {
            Write-Host "The owner of $Path can't be read: $($_.Exception.Message)"
        }
        # An account can shut SYSTEM out of a file it planted, so an unread owner is not trusted.
        if ($owner -in $Trusted) {
            Write-Host "$Path exists, so it is kept."
            exit 0
        }
        $why = if ($owner) { "belonged to $owner" } else { "had an owner that can't be read" }
    }
}

$uri = $null
if (-not [Uri]::TryCreate($Endpoint, [UriKind]::Absolute, [ref] $uri) -or
    -not ($uri.Scheme -eq 'https' -or ($uri.Scheme -eq 'http' -and $uri.IsLoopback))) {
    throw "ENDPOINT '$Endpoint' must be an https URL, or http to a loopback address."
}

$lines = @(
    '# Written by the HyperI Agent installer. Upgrades and repairs leave this file as it is.',
    'sink:',
    '  type: http',
    '  endpoints:',
    "    - url: $(Quoted $Endpoint)"
)
if ($TokenFile) {
    if (-not [IO.Path]::IsPathRooted($TokenFile) -or -not (Test-Path -LiteralPath $TokenFile -PathType Leaf)) {
        throw "TOKENFILE '$TokenFile' must be the absolute path of an existing file."
    }
    $lines += @(
        '      auth:',
        '        type: bearer',
        "        token_file: $(Quoted $TokenFile)"
    )
}

# Written under another name first, as a config cut short would be kept by the next install.
$pending = "$Path.$(Get-Random).new"
try {
    $stream = [IO.File]::Open($pending, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $bytes = (New-Object Text.UTF8Encoding $false).GetBytes(($lines -join "`r`n") + "`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    if ($why) {
        $aside = $found.Name + '.' + (Get-Random) + '.untrusted'
        # -Force renames a hidden one too.
        Rename-Item -LiteralPath $Path -NewName $aside -Force
        Write-Host "$Path $why, which the agent refuses, so it is now $aside."
    }
    # This fails rather than replace a file made since the check above.
    [IO.File]::Move($pending, $Path)
} finally {
    [IO.File]::Delete($pending)
}
Write-Host "Wrote $Path for $($uri.GetLeftPart([UriPartial]::Authority))."
