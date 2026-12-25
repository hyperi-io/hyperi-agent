# Project:   hyperi-agent
# File:      installer/test-msi.ps1
# Purpose:   Installs, upgrades and uninstalls the MSI, checking each step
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

# The site's config, placed before the install as a deployment tool would.
New-Item -ItemType Directory -Force $Data | Out-Null
@"
sink:
  type: file
  path: '$Out'
"@ | Set-Content -Encoding utf8 (Join-Path $Data 'agent.yaml')
# A deployment tool runs as SYSTEM or an administrator, so its file is not a user's.
& icacls.exe (Join-Path $Data 'agent.yaml') /setowner '*S-1-5-32-544' | Out-Null

$Channels = @('Microsoft-Windows-CAPI2/Operational', 'Microsoft-Windows-SMBClient/Operational')
$ChannelEntry = "(A;;0x1;;;$ServiceSid)"
function ChannelAccess([string] $name) { (Get-WinEvent -ListLog $name).SecurityDescriptor }
$OriginalAccess = @{}
foreach ($name in $Channels) { $OriginalAccess[$name] = ChannelAccess $name }
# Windows ships these off, and the install turns them on as the edge-integration-windows WEF GPO does.
$ShippedOff = @('Microsoft-Windows-CAPI2/Operational', 'Microsoft-Windows-DriverFrameworks-UserMode/Operational', 'Microsoft-Windows-LSA/Operational', 'Microsoft-Windows-TaskScheduler/Operational')
function ChannelOn([string] $name) { (Get-WinEvent -ListLog $name).IsEnabled }
foreach ($name in $ShippedOff) { & wevtutil.exe sl $name /e:false }
$OriginalOn = @{}
foreach ($name in $ShippedOff) { $OriginalOn[$name] = ChannelOn $name }

# A member server's Event Log Readers can hold the account before the install, from an earlier
# install or a site's own grant. The install and every upgrade after it find it a member.
Add-LocalGroupMember -SID $EventLogReaders -Member $ServiceSid -ErrorAction Stop

# What a user could leave where the state goes, before the install makes the folder its own.
$planted = Join-Path $Data 'state\cursors'
New-Item -ItemType Directory -Force $planted | Out-Null
& icacls.exe $planted /setowner '*S-1-5-32-545' | Out-Null

$BeforeInstall = Get-Date
Msiexec 'i' $First 'install.log'
$aside = @(Get-ChildItem (Join-Path $Data 'state') -Filter 'cursors.*.untrusted')
Check ($aside.Count -eq 1) "the install set aside the folder a user owned (found $($aside.Count))"
Check ((Get-ExeVersion) -eq $FirstVersion) "the exe is $FirstVersion (found $(Get-ExeVersion))"
foreach ($name in 'LICENSE.txt', 'THIRD-PARTY-NOTICES.txt') {
    Check ((Get-Item (Join-Path (Split-Path $Bin) $name)).Length -gt 1000) "the install placed $name"
}
$selection = @(Get-ChildItem $Data -Filter 'hyperi-wef-*.xml').Count
Check ($selection -eq 6) "the install placed the three levels and the three overlays (found $selection)"
foreach ($name in $Channels) {
    Check ((ChannelAccess $name).Contains($ChannelEntry)) "the account can read $name"
}
foreach ($name in $ShippedOff) {
    Check (ChannelOn $name) "the install enabled $name (was $($OriginalOn[$name]))"
}
# What the agent itself says of the installed config, for a failure below.
$validateOut = Join-Path $env:TEMP 'hyperi-agent-validate.txt'
$redirect = @{ NoNewWindow = $true; RedirectStandardOutput = $validateOut; RedirectStandardError = "$validateOut.err" }
$null = Invoke-Bounded $Bin @('validate', '--config', "`"$(Join-Path $Data 'agent.yaml')`"") 60 'hyperi-agent validate' $redirect
Get-Content $validateOut, "$validateOut.err" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "validate: $_" }
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the install'
$svc = Get-CimInstance Win32_Service -Filter "Name='$Service'"
Check ($svc.StartName -eq $Account) "it runs as $Account (found $($svc.StartName))"
Check ($svc.StartMode -eq 'Auto') 'it starts at boot'
$serviceEnv = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service" -Name Environment -ErrorAction SilentlyContinue).Environment
Check (@($serviceEnv) -contains 'APP_ENV=production') 'the service runs with APP_ENV=production'
$EventSourceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$Service"
$eventSource = Get-ItemProperty $EventSourceKey -ErrorAction SilentlyContinue
Check ($eventSource -and $eventSource.EventMessageFile -like '*\EventCreate.exe' -and $eventSource.TypesSupported -eq 7) 'the install registers the agent''s Application log source'
# The message file is what makes Event Viewer show the string as the text, so read it back rendered.
WaitFor {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $Service; Id = 1; StartTime = $BeforeInstall } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -like 'the service started, version *' }).Count -gt 0
} 30 'Event Viewer shows the start event (id 1) with its text'
$ServiceLog = Join-Path $Data 'state\agent.log'
WaitFor { (Test-Path $ServiceLog) -and (Select-String -Path $ServiceLog -Pattern 'agent starting' -Quiet) } 30 'the service writes its log to state\agent.log'
# Windows Installer keeps ARPPRODUCTICON as ProductIcon in its own product key.
$product = Get-ItemProperty 'HKLM:\SOFTWARE\Classes\Installer\Products\*' |
    Where-Object { $_.PSObject.Properties['ProductName'] -and $_.ProductName -eq 'HyperI Agent' }
Check ([bool]($product -and $product.PSObject.Properties['ProductIcon'])) 'Add or Remove Programs shows its icon'
Check ([bool](& sc.exe qfailure $Service | Select-String 'RESTART')) 'a crash restarts it'
Check ([bool](& sc.exe qfailureflag $Service | Select-String 'NONCRASH_FAILURES:\s+TRUE')) 'an error stop restarts it'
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
# 14 characters at most: net.exe asks before setting a longer one, and waits when it has a console.
$password = 'Hy' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '!1'
& net.exe user $user $password /add | Out-Null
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

# The upgrade runs over cursors the service stored. An account made while the service is stopped
# is an event it has not read, so it must arrive after the upgrade, and no record it had already
# shipped may arrive again.
$Cursors = Join-Path $Data 'state\cursors\cursors.json'
function Get-StoredStreams { @((Get-Content -Raw $Cursors | ConvertFrom-Json).stream) }
function Get-RecordIds { @(Get-Content $Out | ForEach-Object { if ($_ -match '^\{"id":"([0-9a-f]+)"') { $Matches[1] } }) }
WaitFor { (Test-Path $Cursors) -and (Get-StoredStreams).Count -gt 0 } 60 'the service stored its cursors'
Stop-Service $Service -ErrorAction Stop
WaitFor { (Get-Service $Service).Status -eq 'Stopped' } 60 'the service stops before the upgrade'
$streamsBefore = Get-StoredStreams
$idsBefore = @(Get-RecordIds)
$shipped = @{}
foreach ($id in $idsBefore) { $shipped[$id] = $true }
$gapUser = 'hyperigap' + (Get-Random -Maximum 99999)
& net.exe user $gapUser $password /add | Out-Null
& net.exe user $gapUser /delete | Out-Null

Check ((Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }) -contains $ServiceSid) 'the account is already in Event Log Readers before the upgrade'
Msiexec 'i' $Second 'upgrade.log'
Check ((Get-ExeVersion) -eq $SecondVersion) "the upgrade put in the $SecondVersion exe (found $(Get-ExeVersion))"
Check ((Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }) -contains $ServiceSid) 'the upgrade kept the account in Event Log Readers'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the upgrade'
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the upgrade kept the config'
Check (Test-Path $Cursors) 'the upgrade kept the cursors'
WaitFor { Select-String -Path $Out -SimpleMatch -Pattern $gapUser -Quiet } 90 'an account made while the service was down is read after the upgrade'
$kept = Get-StoredStreams
Check (@($streamsBefore | Where-Object { $kept -notcontains $_ }).Count -eq 0) 'every stream stored before the upgrade is still stored'
$replayed = @(Get-RecordIds | Select-Object -Skip $idsBefore.Count | Where-Object { $shipped.ContainsKey($_) })
if ($replayed.Count -gt 0) {
    Select-String -Path $Out -SimpleMatch -Pattern $replayed | Select-Object -First 5 | ForEach-Object { $_.Line }
    Get-Content $ServiceLog -Tail 40 -ErrorAction SilentlyContinue
}
Check ($replayed.Count -eq 0) "the upgrade shipped no record again (found $($replayed.Count))"
Check ((Get-CimInstance Win32_Service -Filter "Name='$Service'").StartName -eq $Account) 'the upgrade kept the account'
foreach ($name in $Channels) {
    $count = ([regex]::Matches((ChannelAccess $name), [regex]::Escape($ChannelEntry))).Count
    Check ($count -eq 1) "the upgrade kept one read entry on $name (found $count)"
}

# An older MSI is refused over a newer agent, unless ALLOWDOWNGRADE=1, which keeps the config.
$p = Invoke-Bounded msiexec.exe @('/i', "`"$First`"", '/qn', '/l*v', 'downgrade-refused.log') 600 'msiexec /i (downgrade-refused.log)'
Check ($p.ExitCode -eq 1603) "an older MSI over a newer agent fails (exit $($p.ExitCode))"
Check (Select-String -Path 'downgrade-refused.log' -SimpleMatch -Pattern 'A newer HyperI Agent is already installed' -Quiet) 'the log says a newer agent is installed'
Msiexec 'i' $First 'downgrade.log' @('ALLOWDOWNGRADE=1')
Check ((Get-ExeVersion) -eq $FirstVersion) "the downgrade put back the $FirstVersion exe (found $(Get-ExeVersion))"
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after a downgrade with ALLOWDOWNGRADE=1'
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the downgrade kept the config'

# An upgrade that fails after the new files and service are in leaves the installed agent as it
# was. With the config gone, ENDPOINT makes the install write one, and a plain http endpoint
# fails that write.
$ConfigKeep = Join-Path $env:SystemDrive 'hyperi-agent-config.keep'
Copy-Item -LiteralPath (Join-Path $Data 'agent.yaml') $ConfigKeep
Remove-Item -LiteralPath (Join-Path $Data 'agent.yaml')
$p = Invoke-Bounded msiexec.exe @('/i', "`"$Second`"", '/qn', '/l*v', 'upgrade-fails.log', 'ENDPOINT=http://intake.example/ingest') 600 'msiexec /i (upgrade-fails.log)'
Check ($p.ExitCode -eq 1603) "an upgrade that fails part way exits 1603 (exit $($p.ExitCode))"
Check ((Get-AgentVersion) -eq $FirstVersion) "the failed upgrade left $FirstVersion installed (found $(Get-AgentVersion))"
Check (Test-Path $Bin) 'the failed upgrade left the binary'
Check ((Get-CimInstance Win32_Service -Filter "Name='$Service'").StartName -eq $Account) 'the failed upgrade left the service and its account'
Check ((Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }) -contains $ServiceSid) 'the failed upgrade left the account in Event Log Readers'
Check (Test-Path $Cursors) 'the failed upgrade left the state'
Check (-not (Test-Path (Join-Path $Data 'agent.yaml'))) 'the failed upgrade wrote no config'
Copy-Item -LiteralPath $ConfigKeep (Join-Path $Data 'agent.yaml')
Remove-Item -LiteralPath $ConfigKeep
Start-Service $Service -ErrorAction SilentlyContinue
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs once the config is back'

# An upgrade that fails after the service was stopped, with the config in place, leaves the agent
# running: the rollback starts it again. UPDATERING outside 0-99 fails the update task's
# registration, which runs after InstallFiles.
$configHash = (Get-FileHash (Join-Path $Data 'agent.yaml')).Hash
$taskBefore = [bool](Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)
$p = Invoke-Bounded msiexec.exe @('/i', "`"$Second`"", '/qn', '/l*v', 'upgrade-fails-configured.log', 'ADDLOCAL=Agent,UpdateTask', 'UPDATERING=abc') 600 'msiexec /i (upgrade-fails-configured.log)'
Check ($p.ExitCode -eq 1603) "an upgrade whose update task fails exits 1603 (exit $($p.ExitCode))"
Check (Select-String -Path 'upgrade-fails-configured.log' -SimpleMatch -Pattern 'UPDATERING is abc' -Quiet) 'the upgrade failed at the update task'
Check ((Get-Service $Service).Status -eq 'Running') 'the rolled-back upgrade left the configured service running'
Check ((Get-AgentVersion) -eq $FirstVersion) "the rolled-back upgrade left $FirstVersion installed (found $(Get-AgentVersion))"
Check ((Get-FileHash (Join-Path $Data 'agent.yaml')).Hash -eq $configHash) 'the rolled-back upgrade kept the config'
$taskAfter = [bool](Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)
Check ($taskAfter -eq $taskBefore) "the rolled-back upgrade left the update task as it was (before: $taskBefore, after: $taskAfter)"

Msiexec 'x' $First 'uninstall.log'
Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the uninstall removed the service'
Check (-not (Test-Path $Bin)) 'the uninstall removed the binary'
Check (-not (Test-Path (Join-Path $Data 'hyperi-wef-*.xml'))) 'the uninstall removed what it installed'
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the uninstall left the site config'
$members = Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }
Check (-not ($members -contains $ServiceSid)) 'the uninstall left Event Log Readers'
foreach ($name in $Channels) {
    $now = ChannelAccess $name
    Check ($now -eq $OriginalAccess[$name]) "the uninstall restored the access on $name (was $($OriginalAccess[$name]), now $now)"
}
foreach ($name in $ShippedOff) {
    $on = ChannelOn $name
    Check ($on -eq $OriginalOn[$name]) "the uninstall left $name as it was (was $($OriginalOn[$name]), now $on)"
}
Check (-not (Test-Path 'HKLM:\SOFTWARE\HyperI')) 'the uninstall removed its record of the channels it changed'

# A drive with less than the 200 MB of headroom the state folder needs refuses the install and
# says how much it wants. STATEFOLDER puts the state folder on a 100 MB drive made for the test.
$smallDisk = Join-Path $env:SystemDrive 'hyperi-agent-small.vhd'
$smallLetter = [char[]](68..90) | Where-Object { -not (Test-Path ('{0}:\' -f $_)) } | Select-Object -Last 1
function Invoke-Diskpart([string[]] $commands) {
    $script = Join-Path $env:SystemDrive 'hyperi-agent-diskpart.txt'
    $commands | Set-Content -Encoding ascii $script
    & diskpart.exe /s $script | ForEach-Object { Write-Host "diskpart: $_" }
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $script -Force
    if ($code -ne 0) { throw "diskpart exited $code" }
}
Invoke-Diskpart @("create vdisk file=`"$smallDisk`" maximum=100 type=expandable", 'attach vdisk', 'create partition primary', 'format fs=ntfs quick label=HyperISmall', "assign letter=$smallLetter")
try {
    WaitFor { Test-Path ('{0}:\' -f $smallLetter) } 30 "the 100 MB drive $smallLetter is mounted"
    $p = Invoke-Bounded msiexec.exe @('/i', "`"$First`"", '/qn', '/l*v', 'install-low-space.log', ('STATEFOLDER={0}:\state\' -f $smallLetter)) 600 'msiexec /i (install-low-space.log)'
    Check ($p.ExitCode -eq 1603) "an install with 100 MB free for its state fails (exit $($p.ExitCode))"
    $said = "Volume: '${smallLetter}:'; required space: 204,800 KB"
    Check (Select-String -Path 'install-low-space.log' -SimpleMatch -Pattern $said -Quiet) "the log names the drive and the 200 MB it needs ($said)"
    Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the refused install left no service'
} finally {
    Invoke-Diskpart @("select vdisk file=`"$smallDisk`"", 'detach vdisk')
    Remove-Item -LiteralPath $smallDisk -Force -ErrorAction SilentlyContinue
}

# The update task refuses a wrong hash, a feed signed by another key, an unsigned feed, a
# downgrade, a path as the MSI name, another channel and an expired feed, each with its reason in
# the Application log. It leaves a held release and one this host's ring isn't offered yet, puts
# the previous release back when the new one stops in its health window, then skips that version.
# Below minimum_safe it installs past the ring wait. The keys are throwaway.
$feedRoot = Join-Path $env:SystemDrive 'hyperi-agent-feed'
$feedDir = Join-Path $feedRoot 'latest'
# A site can end its feed folder in a backslash, which must not swallow the arguments after it.
$siteFeed = "$feedDir\"
New-Item -ItemType Directory -Force $feedDir | Out-Null
$updateKey = New-Object Security.Cryptography.RSACryptoServiceProvider(3072)
$otherKey = New-Object Security.Cryptography.RSACryptoServiceProvider(3072)
$release = Join-Path $feedDir 'hyperi-agent-next.msi'
Copy-Item $Second $release
$releaseHash = (Get-FileHash -LiteralPath $release -Algorithm SHA384).Hash
$UpdateScript = Join-Path $env:ProgramFiles 'HyperI\Agent\Update-HyperIAgent.ps1'
$SettingsFile = Join-Path $env:ProgramFiles 'HyperI\Agent\update-settings.json'
$StatusFile = Join-Path $env:ProgramFiles 'HyperI\Agent\update-status.json'
$UtcFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
function UtcIn([double] $days) { [DateTime]::UtcNow.AddDays($days).ToString($UtcFormat, [Globalization.CultureInfo]::InvariantCulture) }

function Write-SignedJson([string] $path, $fields, $signer, [string] $hash = 'SHA384') {
    $fields | ConvertTo-Json -Depth 4 | Set-Content -Encoding ascii $path
    Remove-Item -LiteralPath "$path.sig" -ErrorAction SilentlyContinue
    if ($signer) {
        $signature = $signer.SignData([IO.File]::ReadAllBytes($path), $hash)
        [IO.File]::WriteAllText("$path.sig", [Convert]::ToBase64String($signature))
    }
}

# A feed that passes every check, with `$change` overriding fields, signed by `$signer`.
function Write-Feed($signer, [hashtable] $change = @{}, [string] $hash = 'SHA384') {
    $fields = @{ version = $SecondVersion; msi = 'hyperi-agent-next.msi'; sha384 = $releaseHash; channel = $channel; expires = UtcIn 1 }
    foreach ($name in $change.Keys) { $fields[$name] = $change[$name] }
    Write-SignedJson (Join-Path $feedDir 'feed.json') $fields $signer $hash
}

function Get-UpdateStatus { Get-Content -Raw $StatusFile | ConvertFrom-Json }

function Set-UpdateSetting([string] $name, $value) {
    $current = Get-Content -Raw $SettingsFile | ConvertFrom-Json
    $current.$name = $value
    $current | ConvertTo-Json | Set-Content -Encoding utf8 $SettingsFile
}

function Start-UpdateTask {
    $before = (Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update').LastRunTime
    Start-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update'
    return $before
}

# Task Scheduler on Windows Server 2022 drops a start made within about a minute of the task's last
# run, whatever its settings, so a task that has not run in 15 s is started again. A retry only
# fires while LastRunTime is unchanged.
function Wait-UpdateTask($before) {
    $script:restart = (Get-Date).AddSeconds(15)
    WaitFor {
        $info = Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update'
        if ($info.LastRunTime -eq $before -and (Get-Date) -gt $script:restart) {
            Write-Host 'retry: starting the task again'
            Start-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update'
            $script:restart = (Get-Date).AddSeconds(15)
        }
        $info.LastRunTime -ne $before -and (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update').State -eq 'Ready'
    } 900 'the update task ran'
    return (Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update').LastTaskResult
}

function Invoke-UpdateTask { Wait-UpdateTask (Start-UpdateTask) }

# What the agent wrote to the Application log since `$since`, its strings and its message.
function Get-AgentEventText([datetime] $since) {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'HyperIAgent'; StartTime = $since } -ErrorAction SilentlyContinue
    return (@($events | ForEach-Object { $_.Message; $_.Properties | ForEach-Object { $_.Value } }) -join "`n")
}

$modulus = [Convert]::ToBase64String($updateKey.ExportParameters($false).Modulus)
Msiexec 'i' $First 'install-task.log' @('ADDLOCAL=Agent,UpdateTask', "UPDATEFEED=$siteFeed", "UPDATEKEY=$modulus", 'UPDATERING=50')
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs with the update task selected'
$task = Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue
Check ([bool]$task) 'the update task is registered'
Check ($task.Principal.UserId -in 'SYSTEM', 'S-1-5-18') "the update task runs as SYSTEM (found $($task.Principal.UserId))"
Check ($task.Actions[0].Arguments -notmatch 'Feed|UpdateKey') 'the task carries neither the feed nor the keys'
$settings = Get-Content -Raw $SettingsFile | ConvertFrom-Json
$channel = $settings.channel
Check ($channel -and (@($settings.keys) -contains $modulus) -and $settings.feed -eq $siteFeed) 'the settings hold the site''s feed and key and the build''s channel'
Check ($settings.ring -eq 50) "the settings hold UPDATERING (found $($settings.ring))"
Check ((Resolve-Path $settings.stateFolder).Path.TrimEnd('\') -eq (Join-Path $Data 'state')) "the settings name the state folder (found $($settings.stateFolder))"
Check ($settings.healthWindowSeconds -eq 900) "the health window is 15 minutes (found $($settings.healthWindowSeconds))"
Set-UpdateSetting 'healthWindowSeconds' 45
$firstVersion = Get-AgentVersion
# The installed release, published beside latest/ as a release is, for the rollback to fetch.
# Its feed has SHA-256 alone, as v0.3.8's does.
$previousDir = Join-Path $feedRoot "v$firstVersion"
New-Item -ItemType Directory -Force $previousDir | Out-Null
Copy-Item $First (Join-Path $previousDir 'hyperi-agent-first.msi')
Write-SignedJson (Join-Path $previousDir 'feed.json') @{
    version = $firstVersion; msi = 'hyperi-agent-first.msi'; channel = $channel; expires = UtcIn -1
    sha256 = (Get-FileHash -LiteralPath $First -Algorithm SHA256).Hash
} $updateKey

# A registration given no feed or key keeps the site's, and takes the package's new defaults,
# as an upgrade that ships a new key does.
$defaultKeys = if (@($settings.defaultKeys).Count) { @($settings.defaultKeys) -join ',' } else { 'none' }
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $UpdateScript -Register -DefaultFeed 'https://example.invalid/latest' -DefaultUpdateKey 'AAAA' -Channel $channel
Check ($LASTEXITCODE -eq 0) 'a registration with new defaults succeeds'
$after = Get-Content -Raw $SettingsFile | ConvertFrom-Json
Check ((@($after.keys) -contains $modulus) -and $after.feed -eq $siteFeed) 'a registration given no feed or key keeps the site''s'
Check ((@($after.defaultKeys) -contains 'AAAA') -and $after.defaultFeed -eq 'https://example.invalid/latest') 'it takes the package''s new defaults'
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $UpdateScript -Register -DefaultFeed $settings.defaultFeed -DefaultUpdateKey $defaultKeys -Channel $channel
Check ($LASTEXITCODE -eq 0) 'the original defaults are restored'

# A repair, which a standard user can start, takes none of the site's values from its command line.
$settingsBefore = Get-Content -Raw $SettingsFile
Msiexec 'fa' $First 'repair.log' @('UPDATEFEED=C:\elsewhere', 'UPDATEKEY=AAAA', 'UPDATERING=0')
Check ((Get-Content -Raw $SettingsFile) -eq $settingsBefore) 'a repair with another feed, key and ring left the settings alone'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after a repair'

# Releases before this one registered the task with Windows' default of mains power alone.
function Get-BatteryLimits {
    $s = (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update').Settings
    $s.DisallowStartIfOnBatteries -or $s.StopIfGoingOnBatteries
}
Check (-not (Get-BatteryLimits)) 'the task runs on battery'
$limited = Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update'
$limited.Settings.DisallowStartIfOnBatteries = $true
$limited.Settings.StopIfGoingOnBatteries = $true
Set-ScheduledTask -InputObject $limited | Out-Null
Check (Get-BatteryLimits) 'the task is limited to mains power, as an older release left it'

# Another product's malformed entry: a DWORD of one byte, which Get-ItemProperty throws on.
$malformed = 'hyperi-agent-test-malformed'
$regFile = Join-Path $env:TEMP 'hyperi-agent-malformed.reg'
@('Windows Registry Editor Version 5.00', '', "[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$malformed]", '"NoModify"=hex(4):01') |
    Set-Content -Encoding unicode $regFile
Invoke-Bounded reg.exe @('import', "`"$regFile`"") 60 'reg import' | Out-Null
Check (Test-Path (Join-Path $UninstallKeys $malformed)) 'another product has a malformed Uninstall entry'

foreach ($case in @(
        @{ change = @{ sha384 = ('0' * 96) }; signer = $updateKey; reason = 'has SHA-384'; what = 'a wrong hash' },
        @{ change = @{ sha384 = $null; sha256 = ('0' * 64) }; signer = $updateKey; reason = 'has SHA-256'; what = 'a wrong hash in a feed with SHA-256 alone' },
        @{ change = @{}; signer = $otherKey; reason = 'not signed by a pinned update key'; what = 'a feed signed by another key' },
        @{ change = @{}; signer = $updateKey; hash = 'SHA1'; reason = 'not signed by a pinned update key'; what = 'a feed signed over SHA-1' },
        @{ change = @{}; signer = $null; reason = 'feed.json.sig'; what = 'an unsigned feed' },
        @{ change = @{ version = '0.0.1' }; signer = $updateKey; reason = 'older than the installed'; what = 'a downgrade' },
        @{ change = @{ msi = '..\hyperi-agent-next.msi' }; signer = $updateKey; reason = 'not a plain MSI file name'; what = 'an MSI named by a path' },
        @{ change = @{ channel = 'other' }; signer = $updateKey; reason = 'is for the other channel'; what = 'a feed for another channel' },
        @{ change = @{ expires = '2020-01-01T00:00:00Z' }; signer = $updateKey; reason = 'expired at'; what = 'an expired feed' })) {
    $hash = if ($case.hash) { $case.hash } else { 'SHA384' }
    Write-Feed $case.signer $case.change $hash
    $started = Get-Date
    $result = Invoke-UpdateTask
    Check ($result -ne 0 -and (Get-AgentVersion) -eq $firstVersion) "$($case.what) is refused (task result $result)"
    $said = Get-AgentEventText $started
    Check ($said -like "*$($case.reason)*") "$($case.what) is refused for its reason, '$($case.reason)': $said"
}

# Signed over SHA-256, as releases before SHA-384 are: reaching held means the signature passed.
Write-Feed $updateKey @{ hold = 'a bad release under test' } 'SHA256'
$started = Get-Date
$result = Invoke-UpdateTask
Check ($result -eq 0 -and (Get-AgentVersion) -eq $firstVersion) "a held release is not installed (task result $result)"
Check ((Get-UpdateStatus).state -eq 'held' -and (Get-UpdateStatus).latest -eq $SecondVersion) 'the status says held, with the feed''s version'
Check ((Get-AgentEventText $started) -like '*a bad release under test*') 'the hold''s reason is in the Application log'
Check (-not (Get-BatteryLimits)) 'a run of the task lifted the mains power limit'

# Bucket 50 waits while the stage reached offers 50 percent, whatever a later stage offers.
$stages = @(@{ from = (UtcIn -2); percent = 10 }, @{ from = (UtcIn -1); percent = 50 }, @{ from = (UtcIn 1); percent = 100 })
Write-Feed $updateKey @{ rollout = $stages }
$result = Invoke-UpdateTask
Check ($result -eq 0 -and (Get-AgentVersion) -eq $firstVersion) "a release not offered to this bucket yet is not installed (task result $result)"
Check ((Get-UpdateStatus).state -eq 'waiting') "the status says waiting (found $((Get-UpdateStatus).state))"

# A release that stops in its health window is replaced by the one before, which comes back with
# its state, and is skipped from then on.
Set-UpdateSetting 'ring' 0
Write-Feed $updateKey @{ rollout = $stages }
$started = Get-Date
$before = Start-UpdateTask
try {
    WaitFor { (Get-AgentVersion) -eq $SecondVersion -and (Get-Service $Service -ErrorAction SilentlyContinue).Status -eq 'Running' } 600 "the task installs $SecondVersion for bucket 0"
} catch {
    $info = Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update'
    Write-Host "task: last run $($info.LastRunTime), result $($info.LastTaskResult), installed $(Get-AgentVersion), service $((Get-Service $Service -ErrorAction SilentlyContinue).Status)"
    Write-Host "status: $(Get-Content -Raw $StatusFile -ErrorAction SilentlyContinue)"
    Write-Host "the update task said: $(Get-AgentEventText $started)"
    throw
}
Stop-Service $Service
$result = Wait-UpdateTask $before
Check ((Get-ExeVersion) -eq $firstVersion) "the rollback put back the $firstVersion exe (found $(Get-ExeVersion))"
if ((Get-AgentVersion) -ne $firstVersion) { Write-Host "the update task said: $(Get-AgentEventText $started)" }
Check ($result -eq 0 -and (Get-AgentVersion) -eq $firstVersion) "a release that stops in its health window is rolled back to $firstVersion (task result $result, found $(Get-AgentVersion))"
WaitFor { (Get-Service $Service -ErrorAction SilentlyContinue).Status -eq 'Running' } 60 'the service runs after the rollback'
$status = Get-UpdateStatus
Check ($status.state -eq 'rolled_back' -and $status.rolled_back_from -eq $SecondVersion) "the status says rolled back from $SecondVersion"
Check ((Get-AgentEventText $started) -like "*Rolled $SecondVersion back to $firstVersion*") 'the rollback is in the Application log'
Check (Test-Path (Join-Path $Data 'state\cursors\cursors.json')) 'the rollback kept the cursors'
$result = Invoke-UpdateTask
Check ($result -eq 0 -and (Get-AgentVersion) -eq $firstVersion -and (Get-UpdateStatus).state -eq 'rolled_back') "the rolled-back release is skipped (task result $result)"

# Below minimum_safe the release goes in past the ring wait. The status file stands in for a feed
# that names a later release, which ends the skip. The agent already refuses its config and runs
# on the last good one, which it reports at every start and is no fault of the new release.
$goodConfig = Get-Content -Raw (Join-Path $Data 'agent.yaml')
Add-Content -Encoding ascii (Join-Path $Data 'agent.yaml') 'not_a_setting: true'
$refusedAt = Join-Path $Data 'state\events\30.last'
$refusedBefore = if (Test-Path $refusedAt) { Get-Content -Raw $refusedAt } else { '' }
Restart-Service $Service
WaitFor { (Test-Path $refusedAt) -and (Get-Content -Raw $refusedAt) -ne $refusedBefore } 60 'the agent refuses its config before the update'
Remove-Item -LiteralPath $StatusFile
Set-UpdateSetting 'ring' 99
Write-Feed $updateKey @{ rollout = $stages; minimum_safe = $SecondVersion }
$started = Get-Date
$result = Invoke-UpdateTask
if ($result -ne 0) { Write-Host "the update task said: $(Get-AgentEventText $started)" }
Check ($result -eq 0) "a host below minimum_safe takes the release past its ring (task result $result)"
Check ((Get-AgentVersion) -eq $SecondVersion) "the update installed $SecondVersion (found $(Get-AgentVersion))"
Check ((Get-AgentEventText $started) -like "*below the minimum safe version $SecondVersion*") 'being below minimum_safe is in the Application log'
Check ((Get-AgentEventText $started) -like '*Not checked*a refused config*') 'the config refused before the update is named as not checked'
$status = Get-UpdateStatus
Check ($status.state -eq 'current' -and $status.latest -eq $SecondVersion -and -not $status.below_minimum_safe) 'the status says current, with the feed''s version, for the heartbeat'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the update'
[IO.File]::WriteAllText((Join-Path $Data 'agent.yaml'), $goodConfig)
Restart-Service $Service

# A rollback Windows Installer refuses leaves the newer release installed and running. The first
# release stands in for the installed one, published with a file that is not an MSI.
Msiexec 'i' $First 'downgrade-again.log' @('ALLOWDOWNGRADE=1')
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs before the second update'
Set-UpdateSetting 'ring' 0
$notAnMsi = Join-Path $previousDir 'hyperi-agent-broken.msi'
Set-Content -Encoding ascii $notAnMsi 'not an MSI'
Write-SignedJson (Join-Path $previousDir 'feed.json') @{
    version = $firstVersion; msi = 'hyperi-agent-broken.msi'; channel = $channel; expires = UtcIn 1
    sha384 = (Get-FileHash -LiteralPath $notAnMsi -Algorithm SHA384).Hash
} $updateKey
Write-Feed $updateKey
$started = Get-Date
$before = Start-UpdateTask
WaitFor { (Get-AgentVersion) -eq $SecondVersion -and (Get-Service $Service -ErrorAction SilentlyContinue).Status -eq 'Running' } 600 "the task installs $SecondVersion again"
Stop-Service $Service
$result = Wait-UpdateTask $before
Check ($result -ne 0 -and (Get-AgentVersion) -eq $SecondVersion) "a rollback that fails leaves $SecondVersion installed (task result $result)"
Check ((Get-AgentEventText $started) -like "*putting $firstVersion back failed*") 'the failed rollback is in the Application log'
$status = Get-UpdateStatus
Check ($status.state -eq 'current' -and $status.rolled_back_from -eq $SecondVersion) "the status has $SecondVersion installed and its rollback (found $($status.state), $($status.rolled_back_from))"
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after a failed rollback'
Remove-Item -LiteralPath (Join-Path $UninstallKeys $malformed)
Check (Test-Path (Join-Path $Data 'agent.yaml')) 'the update kept the config'
Check (Test-Path (Join-Path $Data 'state\cursors\cursors.json')) 'the update kept the cursors'
Check ([bool](Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the update kept its task'
Check ((@((Get-Content -Raw $SettingsFile | ConvertFrom-Json).keys) -contains $modulus)) 'the update kept the site''s key'

Msiexec 'x' $release 'uninstall-task.log'
Check (-not (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the uninstall removed the update task'
Check (-not (Test-Path $SettingsFile)) 'the uninstall removed the update settings'
Check (-not (Test-Path $StatusFile)) 'the uninstall removed the update status'

# ENDPOINT and TOKENFILE write a config when there is none, and the service ships with it. The
# intake is a listener on loopback, which the agent accepts over plain http.
$Config = Join-Path $Data 'agent.yaml'
Remove-Item -LiteralPath $Config
$tokenDir = Join-Path $env:SystemDrive 'hyperi-agent-token'
$tokenFile = Join-Path $tokenDir 'token.txt'
$token = [guid]::NewGuid().ToString('N')
New-Item -ItemType Directory -Force $tokenDir | Out-Null
[IO.File]::WriteAllText($tokenFile, $token)
# Readable by SYSTEM, Administrators and the agent's account alone, as the agent's check asks.
foreach ($item in $tokenDir, $tokenFile) {
    & icacls.exe $item /setowner '*S-1-5-32-544' | Out-Null
    & icacls.exe $item /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*${ServiceSid}:RX" | Out-Null
}
$port = 18000 + (Get-Random -Maximum 1000)
$intake = "http://127.0.0.1:$port/ingest"
$listener = New-Object Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$port/")
$listener.Start()

Msiexec 'i' $First 'install-endpoint.log' @("ENDPOINT=$intake", "TOKENFILE=`"$tokenFile`"")
Check (Test-Path $Config) 'ENDPOINT wrote a config'
$written = Get-Content -Raw $Config
Check ($written.Contains("url: '$intake'") -and $written.Contains("token_file: '$tokenFile'")) "the config names the intake and the token file: $written"
Check (-not $written.Contains($token)) 'the config does not hold the token'
$owner = (Get-Acl $Config).GetOwner([Security.Principal.SecurityIdentifier]).Value
Check ($owner -eq 'S-1-5-18') "SYSTEM owns the written config (found $owner)"
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs on the written config'
& net.exe user $user $password /add | Out-Null
& net.exe user $user /delete | Out-Null
$request = $listener.GetContextAsync()
if (-not $request.Wait(90000)) {
    Get-Content (Join-Path $Data 'state\agent.log') -Tail 20 -ErrorAction SilentlyContinue
    throw 'FAILED: the service posted to the intake within 90 s'
}
$auth = $request.Result.Request.Headers['Authorization']
$request.Result.Response.StatusCode = 200
$request.Result.Response.Close()
Check ($auth -eq "Bearer $token") 'the service posted to the intake with the token from TOKENFILE'

$before = (Get-FileHash -LiteralPath $Config).Hash
Msiexec 'i' $Second 'upgrade-endpoint.log' @('ENDPOINT=https://other.example/ingest')
Check ((Get-FileHash -LiteralPath $Config).Hash -eq $before) 'an upgrade with ENDPOINT kept the config'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after that upgrade'
Msiexec 'x' $Second 'uninstall-endpoint.log'
Check (Test-Path $Config) 'the uninstall left the written config'

# ENDPOINT alone writes a config with no credentials, which the agent's own check accepts.
Remove-Item -LiteralPath $Config
Msiexec 'i' $First 'install-endpoint-only.log' @("ENDPOINT=$intake")
Check (-not (Get-Content -Raw $Config).Contains('auth:')) 'ENDPOINT alone writes no credentials'
$ErrorActionPreference = 'Continue'
& $Bin validate --config $Config 2>&1 | ForEach-Object { Write-Host "validate: $_" }
$validated = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
Check ($validated -eq 0) 'hyperi-agent validate accepts the written config'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs with ENDPOINT alone'
Msiexec 'x' $First 'uninstall-endpoint-only.log'
$listener.Stop()

# An endpoint the agent would refuse fails the install and leaves no config behind.
Remove-Item -LiteralPath $Config
$p = Invoke-Bounded msiexec.exe @('/i', "`"$First`"", '/qn', '/l*v', 'install-bad-endpoint.log', 'ADDLOCAL=Agent,UpdateTask', "UPDATEKEY=$modulus", 'ENDPOINT=http://intake.example/ingest') 600 'msiexec /i (install-bad-endpoint.log)'
Check ($p.ExitCode -eq 1603) "a plain http ENDPOINT fails the install (exit $($p.ExitCode))"
Check (-not (Test-Path $Config)) 'the failed install wrote no config'
Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the failed install left no service'
Check (-not (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the failed install left no update task'
$members = Get-LocalGroupMember -SID $EventLogReaders | ForEach-Object { $_.SID.Value }
Check (-not ($members -contains $ServiceSid)) 'the failed install left Event Log Readers'
foreach ($name in $Channels) { Check ((ChannelAccess $name) -eq $OriginalAccess[$name]) "the failed install restored the access on $name" }
foreach ($name in $ShippedOff) { Check ((ChannelOn $name) -eq $OriginalOn[$name]) "the failed install left $name as it was" }

# With neither a config nor ENDPOINT, the install succeeds and the service waits for a config.
Msiexec 'i' $First 'install-no-config.log'
Check (-not (Test-Path $Config)) 'an install without ENDPOINT writes no config'
Check ((Get-Service $Service).Status -eq 'Stopped') 'the service waits for a config'
Msiexec 'fa' $First 'repair-endpoint.log' @('ENDPOINT=https://elsewhere.example/ingest')
Check (-not (Test-Path $Config)) 'a repair with ENDPOINT writes no config'

# A handle through a share belongs to the kernel, which Windows Installer can't close, so this
# uninstall needs a restart. It must say so with 3010, and 1641 means Windows is going down.
$share = '\\localhost\' + $Bin.Replace(':', '$')
$held = [IO.File]::Open($share, 'Open', 'Read', 'Read')
try {
    $p = Invoke-Bounded msiexec.exe @('/x', "`"$First`"", '/qn', '/l*v', 'uninstall-no-config.log') 600 'msiexec /x (uninstall-no-config.log)'
}
finally { $held.Dispose() }
Check ($p.ExitCode -eq 3010) "an uninstall with the exe held asks for a restart and does not start one (exit $($p.ExitCode))"
Check (-not (Test-Path $EventSourceKey)) 'the uninstall removes the Application log source'
Remove-Item -LiteralPath $tokenDir -Recurse -Force
Write-Host 'MSI install, upgrade, uninstall, the disk-space check, the update task and the written config all checked.'

# Every check above throws on failure, so reaching here passes, whatever the last native
# command left in $LASTEXITCODE.
exit 0
