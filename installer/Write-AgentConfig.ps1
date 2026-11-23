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
An existing file is left as it is, so an upgrade or repair keeps the site's config. The
endpoint must be https, or http to a loopback address, as the agent accepts. The token is named
by file and never written into the config, as an MSI property lands in the install log.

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

if (Test-Path -LiteralPath $Path) {
    Write-Host "$Path exists, so it is kept."
    exit 0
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

# CreateNew fails rather than replace a file made since the check above.
$stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes(($lines -join "`r`n") + "`r`n")
    $stream.Write($bytes, 0, $bytes.Length)
} finally {
    $stream.Dispose()
}
Write-Host "Wrote $Path for $($uri.GetLeftPart([UriPartial]::Authority))."
