# Project:   hyperi-agent
# File:      installer/test-msi.ps1
# Purpose:   Installs, upgrades and uninstalls the MSI, checking each step
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Run as an administrator on a disposable host: it installs a service and makes a local user.
# Usage: test-msi.ps1 -First <msi> -Second <msi of a later version> [-Stage install]
# With no -Stage it runs all five in order, as each needs what the one before it left.

param(
    [Parameter(Mandatory)] [string] $First,
    [Parameter(Mandatory)] [string] $Second,
    [ValidateSet('install', 'update', 'endpoint', 'collector', 'docker')] [string[]] $Stage = @('install', 'update', 'endpoint', 'collector', 'docker')
)

$ErrorActionPreference = 'Stop'
$First = (Resolve-Path $First).Path
$Second = (Resolve-Path $Second).Path
$Service = 'HyperIAgent'
$Account = "NT SERVICE\$Service"
$ServiceSid = 'S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915'
# Event Log Readers and Performance Monitor Users.
$ReaderGroups = 'S-1-5-32-573', 'S-1-5-32-558'
$Data = Join-Path $env:ProgramData 'HyperI\Agent'
$Out = Join-Path $Data 'state\out.ndjson'
$Bin = Join-Path $env:ProgramFiles 'HyperI\Agent\hyperi-agent.exe'

function Check([bool] $ok, [string] $what) {
    if (-not $ok) { throw "FAILED: $what" }
    Write-Host "ok: $what"
}

# How many of the two groups hold the service's account.
function ReaderGroupsJoined {
    @($ReaderGroups | Where-Object {
        (Get-LocalGroupMember -SID $_ | ForEach-Object { $_.SID.Value }) -contains $ServiceSid
    }).Count
}

# Runs `$file` and waits at most `$seconds`, so a hung installer fails the step with its name.
function Invoke-Bounded([string] $file, [string[]] $arguments, [int] $seconds, [string] $what, [hashtable] $extra = @{}) {
    $p = Start-Process $file -ArgumentList $arguments -PassThru @extra
    # Windows PowerShell reads ExitCode as null unless the handle was taken before the exit.
    $null = $p.Handle
    if (-not $p.WaitForExit($seconds * 1000)) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        throw "FAILED: $what did not finish within $seconds s"
    }
    $p
}

function Msiexec([string] $verb, [string] $msi, [string] $log, [string[]] $properties = @()) {
    $p = Invoke-Bounded msiexec.exe (@("/$verb", "`"$msi`"", '/qn', '/l*v', "`"$log`"") + $properties) 600 "msiexec /$verb ($log)"
    if ($p.ExitCode -ne 0) {
        Get-Content $log -Tail 60
        throw "msiexec /$verb $msi exited $($p.ExitCode)"
    }
}

function WaitFor([scriptblock] $done, [int] $seconds, [string] $what) {
    $until = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $until) {
        if (& $done) { Write-Host "ok: $what"; return }
        Start-Sleep -Milliseconds 500
    }
    throw "FAILED: $what within $seconds s"
}

$UninstallKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
function Get-AgentVersion {
    # An install or rollback still finishing can delete an Uninstall key mid-read, so that read is retried.
    for ($try = 1; ; $try++) {
        try {
            foreach ($key in Get-ChildItem $UninstallKeys) {
                if ($key.GetValue('DisplayName') -eq 'HyperI Agent') { return $key.GetValue('DisplayVersion') }
            }
            return ''
        } catch {
            if ($try -ge 10) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
}

# The version in the exe on disk, which Windows Installer compares when it decides what to replace.
function Get-ExeVersion {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Bin)
    '{0}.{1}.{2}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart
}
$FirstVersion = [regex]::Match((Split-Path $First -Leaf), '\d+\.\d+\.\d+').Value
$SecondVersion = [regex]::Match((Split-Path $Second -Leaf), '\d+\.\d+\.\d+').Value

function RuleFor([string] $path, [string] $sid) {
    (Get-Acl $path).Access | Where-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid
    }
}

$Channels = @('Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-SMBServer/Audit')
$ChannelEntry = "(A;;0x1;;;$ServiceSid)"
function ChannelAccess([string] $name) { (Get-WinEvent -ListLog $name).SecurityDescriptor }
# Windows ships these off, and the install turns them on as the edge-integration-windows WEF GPO does.
$ShippedOff = @('Microsoft-Windows-DriverFrameworks-UserMode/Operational', 'Microsoft-Windows-LSA/Operational', 'Microsoft-Windows-TaskScheduler/Operational')
# IIS brings this one.
if (Get-WinEvent -ListLog 'Microsoft-IIS-Configuration/Operational' -ErrorAction SilentlyContinue) { $ShippedOff += 'Microsoft-IIS-Configuration/Operational' }
function ChannelOn([string] $name) { (Get-WinEvent -ListLog $name).IsEnabled }
# Read once, before the first install, so each stage compares with the host as it was.
$BaselineFile = Join-Path $env:TEMP 'hyperi-agent-channels.xml'
if ($Stage[0] -eq 'install') {
    # One is on, as an administrator may have it, and an uninstall has to leave it so.
    foreach ($name in $ShippedOff) {
        $isOn = $name -eq $ShippedOff[0]
        & wevtutil.exe sl $name "/e:$isOn".ToLowerInvariant()
        Check ($LASTEXITCODE -eq 0 -and (ChannelOn $name) -eq $isOn) "$name is $isOn before the install"
    }
    $OriginalAccess = @{}
    foreach ($name in $Channels) { $OriginalAccess[$name] = ChannelAccess $name }
    $OriginalOn = @{}
    foreach ($name in $ShippedOff) { $OriginalOn[$name] = ChannelOn $name }
    Export-Clixml -Path $BaselineFile -InputObject @{ Access = $OriginalAccess; On = $OriginalOn }
} else {
    $baseline = Import-Clixml -Path $BaselineFile
    $OriginalAccess = $baseline.Access
    $OriginalOn = $baseline.On
}

# The site's config, placed before the install as a deployment tool would.
function Write-SiteConfig {
    New-Item -ItemType Directory -Force $Data | Out-Null
    @"
sink:
  type: file
  path: '$Out'
metrics:
  interval_secs: 10
  otlp:
    endpoint: http://127.0.0.1:4318
    protocol: http
"@ | Set-Content -Encoding utf8 (Join-Path $Data 'agent.yaml')
    # A deployment tool runs as SYSTEM or an administrator, so its file is not a user's.
    & icacls.exe (Join-Path $Data 'agent.yaml') /setowner '*S-1-5-32-544' | Out-Null
}

# Everything on the host with the product's name or its account on it.
function HostTraces {
    $services = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $folders = $env:ProgramFiles, $env:ProgramData, (Join-Path $env:SystemDrive 'Users'), (Join-Path $env:SystemRoot 'System32\Tasks')
    @(
        Get-ChildItem $folders -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
        Get-ChildItem $services, "$services\EventLog\Application", 'HKLM:\SOFTWARE' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }
        # Windows keeps one loaded until a restart, which the uninstall says.
        Get-CimInstance Win32_UserProfile -Filter "SID='$ServiceSid'" | Where-Object { -not $_.Loaded } | ForEach-Object { "HyperI profile $($_.LocalPath)" }
    ) | Where-Object { $_ -like '*HyperI*' -and $_ -notlike '*hyperitest*' }
}
$TracesBefore = @(HostTraces)
function Check-NoTrace([string] $what) {
    $left = @(HostTraces | Where-Object { $TracesBefore -notcontains $_ })
    Check ($left.Count -eq 0) "$what leaves the host as it was (found $($left -join ', '))"
}

$EventSourceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$Service"
$user = 'hyperitest' + (Get-Random -Maximum 99999)
# 14 characters at most: net.exe asks before setting a longer one, and waits when it has a console.
$password = 'Hy' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!1'

foreach ($one in $Stage) {
    . (Join-Path $PSScriptRoot "test-msi-$one.ps1")
    Write-Host "MSI test, stage ${one}: all checked."
}

# Every check above throws on failure, so reaching here passes, whatever the last native
# command left in $LASTEXITCODE.
exit 0
