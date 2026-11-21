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

function Msiexec([string] $verb, [string] $msi, [string] $log, [string[]] $properties = @()) {
    $p = Start-Process msiexec.exe -ArgumentList (@("/$verb", "`"$msi`"", '/qn', '/l*v', "`"$log`"") + $properties) -Wait -PassThru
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
$serviceEnv = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment -ErrorAction SilentlyContinue).Environment
Check (@($serviceEnv) -contains 'APP_ENV=production') 'the service runs with APP_ENV=production'
$ServiceLog = Join-Path $Data 'state\agent.log'
WaitFor { (Test-Path $ServiceLog) -and (Select-String -Path $ServiceLog -Pattern 'agent starting' -Quiet) } 30 'the service writes its log to state\agent.log'
# Windows Installer keeps ARPPRODUCTICON as ProductIcon in its own product key.
$product = Get-ItemProperty 'HKLM:\SOFTWARE\Classes\Installer\Products\*' |
    Where-Object { $_.PSObject.Properties['ProductName'] -and $_.ProductName -eq 'HyperI Agent' }
Check ([bool]($product -and $product.PSObject.Properties['ProductIcon'])) 'Add or Remove Programs shows its icon'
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

# A17: the update task refuses a wrong hash and an unsigned release, and installs a signed newer
# one, with a throwaway signing certificate this machine trusts as a root.
$SecondVersion = [regex]::Match((Split-Path $Second -Leaf), '\d+\.\d+\.\d+').Value
$feedDir = Join-Path $env:SystemDrive 'hyperi-agent-feed'
New-Item -ItemType Directory -Force $feedDir | Out-Null
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=HyperI Agent test signing' -CertStoreLocation Cert:\LocalMachine\My
$rootStore = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
$rootStore.Open('ReadWrite')
$rootStore.Add($cert)
$rootStore.Close()
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName | Select-Object -Last 1
Check ([bool]$signtool) 'signtool is on the runner'
$signed = Join-Path $feedDir 'hyperi-agent-signed.msi'
$unsigned = Join-Path $feedDir 'hyperi-agent-unsigned.msi'
Copy-Item $Second $signed
Copy-Item $Second $unsigned
$ErrorActionPreference = 'Continue'
& $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint /sm /s My $signed 2>&1 | ForEach-Object { Write-Host "signtool: $_" }
$signedOk = $LASTEXITCODE -eq 0
$ErrorActionPreference = 'Stop'
Check $signedOk 'signtool signed the test release'

function Write-Feed([string] $msi, [string] $sha256) {
    @{ version = $SecondVersion; msi = $msi; sha256 = $sha256 } | ConvertTo-Json |
        Set-Content -Encoding ascii (Join-Path $feedDir 'feed.json')
}

function Get-AgentVersion {
    $entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'HyperI Agent' } |
        Select-Object -First 1
    if ($entry) { return $entry.DisplayVersion }
    return ''
}

function Invoke-UpdateTask {
    $before = (Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update').LastRunTime
    Start-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update'
    WaitFor {
        $info = Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update'
        $info.LastRunTime -ne $before -and (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update').State -eq 'Ready'
    } 600 'the update task ran'
    return (Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update').LastTaskResult
}

Msiexec 'i' $First 'install-task.log' @('ADDLOCAL=Agent,UpdateTask', "UPDATEFEED=`"$feedDir`"", "UPDATEROOT=$($cert.Thumbprint)")
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs with the update task selected'
$task = Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue
Check ([bool]$task) 'the update task is registered'
Check ($task.Principal.UserId -in 'SYSTEM', 'S-1-5-18') "the update task runs as SYSTEM (found $($task.Principal.UserId))"
$firstVersion = Get-AgentVersion

Write-Feed 'hyperi-agent-signed.msi' ('0' * 64)
$result = Invoke-UpdateTask
Check ($result -ne 0 -and (Get-AgentVersion) -eq $firstVersion) "a wrong hash is refused (task result $result)"

Write-Feed 'hyperi-agent-unsigned.msi' (Get-FileHash -LiteralPath $unsigned -Algorithm SHA256).Hash
$result = Invoke-UpdateTask
Check ($result -ne 0 -and (Get-AgentVersion) -eq $firstVersion) "an unsigned release is refused (task result $result)"

Write-Feed 'hyperi-agent-signed.msi' (Get-FileHash -LiteralPath $signed -Algorithm SHA256).Hash
$result = Invoke-UpdateTask
if ($result -ne 0) {
    Write-Host 'the update task said:'
    & wevtutil.exe qe Application /c:3 /rd:true /f:text "/q:*[System[Provider[@Name='HyperIAgent']]]" | Select-String 'update task' | ForEach-Object { Write-Host "  $_" }
    $updateLog = Join-Path $Data 'state\update.log'
    if (Test-Path $updateLog) { Get-Content $updateLog -Tail 40 | ForEach-Object { Write-Host "  $_" } }
}
Check ($result -eq 0) "a signed newer release is accepted (task result $result)"
Check ((Get-AgentVersion) -eq $SecondVersion) "the update installed $SecondVersion (found $(Get-AgentVersion))"
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the update'
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the update kept the config'
Check (Test-Path (Join-Path $Data 'state\cursors\cursors.json')) 'the update kept the cursors'
Check ([bool](Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the update kept its task'

Msiexec 'x' $signed 'uninstall-task.log'
Check (-not (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the uninstall removed the update task'
Write-Host 'MSI install, upgrade, uninstall and the update task all checked.'

# Every check above throws on failure, so reaching here passes, whatever the last native
# command left in $LASTEXITCODE.
exit 0
