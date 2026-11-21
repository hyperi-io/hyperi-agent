# Project:   hyperi-agent
# File:      installer/test-msi.ps1
# Purpose:   Installs, upgrades and uninstalls the MSI, checking each step (A14)
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Run as an administrator on a disposable host: it installs a service and makes a local user.
# Usage: test-msi.ps1 -First <msi> -Second <msi of a later version>

param(
    [Parameter(Mandatory)] [string] $First,
    [Parameter(Mandatory)] [string] $Second
)

$ErrorActionPreference = 'Stop'
$First = (Resolve-Path $First).Path
$Second = (Resolve-Path $Second).Path
$Service = 'HyperIAgent'
$Account = "NT SERVICE\$Service"
$ServiceSid = 'S-1-5-80-3245711374-147322624-2467462954-752962561-3779156915'
$EventLogReaders = 'S-1-5-32-573'
$Data = Join-Path $env:ProgramData 'HyperI\Agent'
$Out = Join-Path $Data 'state\out.ndjson'
$Bin = Join-Path $env:ProgramFiles 'HyperI\Agent\hyperi-agent.exe'

function Check([bool] $ok, [string] $what) {
    if (-not $ok) { throw "FAILED: $what" }
    Write-Host "ok: $what"
}

function Msiexec([string] $verb, [string] $msi, [string] $log) {
    $p = Start-Process msiexec.exe -ArgumentList "/$verb", "`"$msi`"", '/qn', '/l*v', "`"$log`"" -Wait -PassThru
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

function RuleFor([string] $path, [string] $sid) {
    (Get-Acl $path).Access | Where-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid
    }
}

# The site's config, placed before the install as a deployment tool would.
New-Item -ItemType Directory -Force $Data | Out-Null
@"
sink:
  type: file
  path: '$Out'
"@ | Set-Content -Encoding utf8 (Join-Path $Data 'agent.yaml')
# A deployment tool runs as SYSTEM or an administrator, so its file is not a user's.
& icacls.exe (Join-Path $Data 'agent.yaml') /setowner '*S-1-5-32-544' | Out-Null

Msiexec 'i' $First 'install.log'
# What the agent itself says of the installed config, for a failure below.
$ErrorActionPreference = 'Continue'
& $Bin validate --config (Join-Path $Data 'agent.yaml') 2>&1 | ForEach-Object { Write-Host "validate: $_" }
$ErrorActionPreference = 'Stop'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the install'
$svc = Get-CimInstance Win32_Service -Filter "Name='$Service'"
Check ($svc.StartName -eq $Account) "it runs as $Account (found $($svc.StartName))"
Check ($svc.StartMode -eq 'Auto') 'it starts at boot'
$entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
    Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'HyperI Agent' }
Check ([bool]($entry -and $entry.DisplayIcon)) 'Add or Remove Programs shows its icon'
Check ([bool](& sc.exe qfailure $Service | Select-String 'RESTART')) 'a crash restarts it'
$members = Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }
Check ($members -contains $ServiceSid) 'the account is in Event Log Readers'

Check ((Get-Acl $Data).AreAccessRulesProtected) 'the data folder inherits nothing'
foreach ($folder in (Split-Path $Data), $Data, (Join-Path $Data 'state')) {
    $owner = (Get-Acl $folder).GetOwner([Security.Principal.SecurityIdentifier]).Value
    Check ($owner -eq 'S-1-5-18') "SYSTEM owns $folder, which an administrator made first"
}
$read = RuleFor $Data $ServiceSid
Check ($read -and -not ($read.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData)) 'the account cannot write the config folder'
$users = RuleFor $Data 'S-1-5-32-545'
Check (-not $users) 'Users have no access to the config folder'
$modify = RuleFor (Join-Path $Data 'state') $ServiceSid
Check ($modify -and ($modify.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify) 'the account can modify the state folder'

# Security events the shipped selection takes, such as 4720 for an account created. Any
# record from the Security auditing provider shows the account can read the channel.
& auditpol.exe /set /subcategory:'{0CCE9235-69AE-11D9-BED3-505054503030}' /success:enable | ForEach-Object { Write-Host "auditpol: $_" }
$user = 'hyperitest' + (Get-Random -Maximum 99999)
& net.exe user $user ('Hy' + [guid]::NewGuid().ToString('N') + '!1') /add | Out-Null
& net.exe user $user /delete | Out-Null
try {
    WaitFor { (Test-Path $Out) -and (Select-String -Path $Out -SimpleMatch -Pattern '"provider":"Microsoft-Windows-Security-Auditing"' -Quiet) } 60 'the service account read the Security channel'
} catch {
    Write-Host "service: $((Get-Service $Service).Status)"
    if (Test-Path $Out) {
        Write-Host "sink: $((Get-Item $Out).Length) bytes, last lines:"
        Get-Content $Out -Tail 3 | ForEach-Object { Write-Host "  $($_.Substring(0, [Math]::Min(300, $_.Length)))" }
    } else {
        Write-Host "sink: $Out does not exist"
    }
    Write-Host 'the agent''s events:'
    & wevtutil.exe qe Application /c:3 /rd:true /f:xml "/q:*[System[Provider[@Name='$Service']]]"
    Write-Host 'event 4720 in Security:'
    & wevtutil.exe qe Security /c:1 /rd:true /f:text '/q:*[System[(EventID=4720)]]'
    throw
}

Msiexec 'i' $Second 'upgrade.log'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the upgrade'
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the upgrade kept the config'
Check (Test-Path (Join-Path $Data 'state\cursors\cursors.json')) 'the upgrade kept the cursors'
Check ((Get-CimInstance Win32_Service -Filter "Name='$Service'").StartName -eq $Account) 'the upgrade kept the account'

Msiexec 'x' $Second 'uninstall.log'
Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the uninstall removed the service'
Check (-not (Test-Path $Bin)) 'the uninstall removed the binary'
Check (-not (Test-Path (Join-Path $Data 'queries.xml'))) 'the uninstall removed what it installed'
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the uninstall left the site config'
$members = Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }
Check (-not ($members -contains $ServiceSid)) 'the uninstall left Event Log Readers'
Write-Host 'MSI install, upgrade and uninstall all checked.'

# Every check above throws on failure, so reaching here passes, whatever the last native
# command left in $LASTEXITCODE.
exit 0
