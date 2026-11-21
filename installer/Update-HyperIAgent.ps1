# Project:   hyperi-agent
# File:      installer/Update-HyperIAgent.ps1
# Purpose:   The opt-in update task: installs a newer, correctly signed agent MSI
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

<#
.SYNOPSIS
Installs a newer HyperI Agent from the release feed when its hash and signer check out.

.DESCRIPTION
Reads feed.json (version, msi, sha256) from the feed, and when it names a newer version than the
one installed, stages the MSI where only SYSTEM and Administrators can write, holds it open
against change, checks its SHA-256 against the feed and its Authenticode signature against the
pinned root thumbprints, then hands it to Windows Installer. Exits non-zero on any refusal.

-Register and -Unregister add and remove the daily scheduled task that runs it as SYSTEM.

.PARAMETER Feed
An https:// URL, or a folder, holding feed.json and the MSI it names.

.PARAMETER TrustedRoot
The thumbprints of the root certificates a release's signer must chain to.
#>
[CmdletBinding(DefaultParameterSetName = 'Update')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [Parameter(Mandatory, ParameterSetName = 'Register')]
    [string] $Feed,

    [Parameter(Mandatory, ParameterSetName = 'Update')]
    [Parameter(ParameterSetName = 'Register')]
    [AllowEmptyString()] [AllowEmptyCollection()]
    [string[]] $TrustedRoot = @(),

    [Parameter(Mandatory, ParameterSetName = 'Register')] [switch] $Register,
    [Parameter(Mandatory, ParameterSetName = 'Unregister')] [switch] $Unregister
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$TaskPath = '\HyperI\'
$TaskName = 'Agent update'
$ProductName = 'HyperI Agent'

function Register-UpdateTask {
    $roots = @($TrustedRoot | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
    $existing = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    # A running task is the update installing this package, and an upgrade given no root keeps
    # the task it finds: either way its definition stays as it is.
    if ($existing -and ($existing.State -eq 'Running' -or -not $roots)) { return }
    if (-not $roots) { throw 'No trusted root thumbprint given (UPDATEROOT), so no release could pass the signer check.' }
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Feed "{1}" -TrustedRoot "{2}"' -f $PSCommandPath, $Feed, ($roots -join ',')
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

function Assert-Signed([string] $Path, [string[]] $Roots) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid') {
        throw "$Path is not validly signed (status $($signature.Status))."
    }
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    [void]$chain.Build($signature.SignerCertificate)
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
    if ($Roots -notcontains $root) {
        throw "$Path is signed under root $root, which is not a pinned root."
    }
}

if ($Unregister) {
    Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    exit 0
}
if ($Register) {
    Register-UpdateTask
    exit 0
}

$roots = @($TrustedRoot | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { $_.ToUpperInvariant() })
$staging = New-StagingDirectory
$locks = @()
try {
    $feedFile = Join-Path $staging 'feed.json'
    Get-FeedFile 'feed.json' $feedFile
    $locks += Lock-File $feedFile
    $release = Get-Content -Raw -LiteralPath $feedFile | ConvertFrom-Json
    $wanted = [version]$release.version
    $installed = Get-InstalledVersion
    if ($installed -and $wanted -le $installed) {
        Write-Output "Up to date: $installed installed, the feed has $wanted."
        exit 0
    }
    if ($release.msi -notmatch '^[A-Za-z0-9._-]+\.msi$') {
        throw "The feed names $($release.msi), which is not a plain MSI file name."
    }
    $msi = Join-Path $staging $release.msi
    Get-FeedFile $release.msi $msi
    $locks += Lock-File $msi
    $hash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    if ($hash -ne ([string]$release.sha256).ToUpperInvariant()) {
        throw "$($release.msi) has SHA-256 $hash, and the feed says $($release.sha256)."
    }
    Assert-Signed $msi $roots
    $log = Join-Path $env:ProgramData 'HyperI\Agent\state\update.log'
    # 1618: another installation is running. It is waited out for up to 10 minutes.
    $until = (Get-Date).AddMinutes(10)
    do {
        $process = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
        if ($process.ExitCode -ne 1618) { break }
        Start-Sleep -Seconds 15
    } while ((Get-Date) -lt $until)
    if ($process.ExitCode -notin 0, 3010) {
        throw "Windows Installer exited $($process.ExitCode) installing $wanted. Its log: $log"
    }
    Write-Output "Installed $wanted over $installed."
} catch {
    # A scheduled task's output goes nowhere, so a refusal or failure is written where an
    # admin looks. The source registers on first use, which SYSTEM may do.
    [Diagnostics.EventLog]::WriteEntry('HyperIAgent', "The update task stopped: $($_.Exception.Message)", 'Error')
    throw
} finally {
    foreach ($lock in $locks) { $lock.Dispose() }
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}
