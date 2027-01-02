# Project:   hyperi-agent
# File:      installer/test-msi-install.ps1
# Purpose:   The MSI's install, upgrade, downgrade, failed upgrades and uninstall
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# test-msi.ps1 runs it, with its own helpers and settings in scope.

Write-SiteConfig

# A stand-in for a collector, which keeps the metrics it is sent.
$Sent = Join-Path $env:TEMP 'hyperi-agent-metrics.bin'
Remove-Item -LiteralPath $Sent -ErrorAction SilentlyContinue
$collector = Start-Job -ArgumentList $Sent -ScriptBlock {
    param([string] $to)
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add('http://127.0.0.1:4318/')
    $listener.Start()
    while ($true) {
        $context = $listener.GetContext()
        $file = [IO.File]::Open($to, 'Append', 'Write', 'Read')
        $context.Request.InputStream.CopyTo($file)
        $file.Close()
        $context.Response.ContentType = 'application/x-protobuf'
        $context.Response.Close()
    }
}

# A member server's Event Log Readers can hold the account before the install, from an earlier
# install or a site's own grant. The install and every upgrade after it find it a member.
Add-LocalGroupMember -SID $ReaderGroups[0] -Member $ServiceSid -ErrorAction Stop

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
$lists = foreach ($level in 'low', 'medium', 'high') { $level; "no-sysmon-$level" }
$lists += 'ad-ds', 'ad-fs', 'developer', 'dns-server', 'file-server', 'iis', 'mssql', 'nps', 'rd-gateway', 'rras', 'sshd'
$wanted = ($lists | ForEach-Object { "hyperi-wef-$_.xml" } | Sort-Object) -join ' '
$found = (Get-ChildItem $Data -Filter 'hyperi-wef-*.xml' | ForEach-Object { $_.Name } | Sort-Object) -join ' '
Check ($found -eq $wanted) "the install placed every query list (found $found)"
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
$eventSource = Get-ItemProperty $EventSourceKey -ErrorAction SilentlyContinue
Check ($eventSource -and $eventSource.EventMessageFile -like '*\EventCreate.exe' -and $eventSource.TypesSupported -eq 7) 'the install registers the agent''s Application log source'
# The message file is what makes Event Viewer show the string as the text, so read it back rendered.
WaitFor {
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $Service; Id = 1; StartTime = $BeforeInstall } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -like 'the service started, version *' }).Count -gt 0
} 30 'Event Viewer shows the start event (id 1) with its text'
$ServiceLog = Join-Path $Data 'state\agent.log'
WaitFor { (Test-Path $ServiceLog) -and (Select-String -Path $ServiceLog -Pattern 'agent starting' -Quiet) } 30 'the service writes its log to state\agent.log'
WaitFor { Select-String -Path $ServiceLog -Pattern 'the first records since the start are delivered' -Quiet } 60 'the service delivers its first records'
# Windows Installer keeps ARPPRODUCTICON as ProductIcon in its own product key.
$product = Get-ItemProperty 'HKLM:\SOFTWARE\Classes\Installer\Products\*' |
    Where-Object { $_.PSObject.Properties['ProductName'] -and $_.ProductName -eq 'HyperI Agent' }
Check ([bool]($product -and $product.PSObject.Properties['ProductIcon'])) 'Add or Remove Programs shows its icon'
Check ([bool](& sc.exe qfailure $Service | Select-String 'RESTART')) 'a crash restarts it'
Check ([bool](& sc.exe qfailureflag $Service | Select-String 'NONCRASH_FAILURES:\s+TRUE')) 'an error stop restarts it'
Check ((ReaderGroupsJoined) -eq 2) 'the account is in Event Log Readers and Performance Monitor Users'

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

# What the host's metrics are read from depends on the account, so this is the installed service's own.
$metrics = 'system.cpu.time', 'system.memory.usage', 'system.disk.io', 'system.filesystem.usage', 'system.network.io', 'system.process.count'
try {
    WaitFor {
        (Test-Path $Sent) -and -not ($metrics | Where-Object { -not (Select-String -LiteralPath $Sent -SimpleMatch -Pattern $_ -Quiet) })
    } 60 "the service account measured $($metrics -join ', ')"
} catch {
    Write-Host "the stand-in collector: $($collector.State)"
    Receive-Job $collector -ErrorAction Continue
    throw
}
Stop-Job $collector
Remove-Job $collector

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

# Out of one, as an account that an earlier release made is.
Remove-LocalGroupMember -SID 'S-1-5-32-558' -Member $Account
Check ((ReaderGroupsJoined) -eq 1) 'the account is in one group before the upgrade'
# What an earlier version left: a channel it read and turned on, which this one leaves alone.
$gone = 'Microsoft-Windows-CAPI2/Operational'
$goneAccess = ChannelAccess $gone
function Add-GoneChannel {
    & wevtutil.exe sl $gone /e:true "/ca:$goneAccess$ChannelEntry"
    New-ItemProperty -Path 'HKLM:\SOFTWARE\HyperI\Agent\ChannelAccess' -Name $gone -Value $goneAccess -PropertyType String | Out-Null
    New-ItemProperty -Path 'HKLM:\SOFTWARE\HyperI\Agent\ChannelEnabled' -Name $gone -Value 1 -PropertyType DWord | Out-Null
    Check ((ChannelOn $gone) -and (ChannelAccess $gone).Contains($ChannelEntry)) "$gone is as an earlier version left it"
}
Add-GoneChannel
Msiexec 'i' $Second 'upgrade.log'
Check (-not (ChannelOn $gone)) "the upgrade turned $gone off"
Check ((ChannelAccess $gone) -eq $goneAccess) "the upgrade restored the access on $gone (was $goneAccess, now $(ChannelAccess $gone))"
Check ((Get-ExeVersion) -eq $SecondVersion) "the upgrade put in the $SecondVersion exe (found $(Get-ExeVersion))"
Check ((ReaderGroupsJoined) -eq 2) 'the upgrade put the account in both groups'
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
Add-GoneChannel
Remove-Item -LiteralPath (Join-Path $Data 'agent.yaml')
$p = Invoke-Bounded msiexec.exe @('/i', "`"$Second`"", '/qn', '/l*v', 'upgrade-fails.log', 'ENDPOINT=http://intake.example/ingest') 600 'msiexec /i (upgrade-fails.log)'
Check ($p.ExitCode -eq 1603) "an upgrade that fails part way exits 1603 (exit $($p.ExitCode))"
Check ((Get-AgentVersion) -eq $FirstVersion) "the failed upgrade left $FirstVersion installed (found $(Get-AgentVersion))"
Check (Test-Path $Bin) 'the failed upgrade left the binary'
Check ((Get-CimInstance Win32_Service -Filter "Name='$Service'").StartName -eq $Account) 'the failed upgrade left the service and its account'
Check ((ReaderGroupsJoined) -eq 2) 'the failed upgrade left the account in both groups'
Check (Test-Path $Cursors) 'the failed upgrade left the state'
Check (-not (Test-Path (Join-Path $Data 'agent.yaml'))) 'the failed upgrade wrote no config'
Check ((ChannelOn $gone) -and (ChannelAccess $gone).Contains($ChannelEntry)) "the failed upgrade left $gone, which the installed version reads"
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

# A full uninstall leaves the records that may not have been sent, and nothing else.
Stop-Service $Service
$spool = Join-Path $Data 'state\spool'
New-Item -ItemType Directory -Force $spool | Out-Null
[IO.File]::WriteAllText((Join-Path $spool '0.q'), 'not sent')
[IO.File]::WriteAllText((Join-Path $spool '1.q'), '')
# The agent's account can write to the state folder, so a link there isn't followed.
$outside = Join-Path $env:SystemDrive 'hyperi-agent-outside'
New-Item -ItemType Directory -Force $outside | Out-Null
[IO.File]::WriteAllText((Join-Path $outside 'keep.txt'), 'keep')
New-Item -ItemType Junction -Path (Join-Path $spool 'link') -Value $outside | Out-Null
$kept = @($Out, (Join-Path $Data 'state\site\spool\0.q'), (Join-Path $spool '0.q'))
New-Item -ItemType Directory -Force (Split-Path $kept[1]) | Out-Null
[IO.File]::WriteAllText($kept[1], 'not sent')
Msiexec 'x' $First 'uninstall.log'
Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the uninstall removed the service'
Check (-not (Test-Path (Split-Path $Bin))) 'the uninstall removed the install folder'
$left = @(Get-ChildItem $Data -Recurse -Force -File | ForEach-Object { $_.FullName })
Check ((($left | Sort-Object) -join '|') -eq ($kept -join '|')) "the uninstall left the unsent records alone (found $($left -join ', '))"
Check (Test-Path (Join-Path $outside 'keep.txt')) 'the uninstall followed no link'
Remove-Item -LiteralPath (Join-Path $outside 'keep.txt')
Remove-Item -LiteralPath $outside
Check (Select-String -Path 'uninstall.log' -SimpleMatch -Pattern "3 file(s) may hold records that weren't sent" -Quiet) 'and its log names them'
Check ((ReaderGroupsJoined) -eq 0) 'the uninstall left both groups'
foreach ($name in $Channels) {
    $now = ChannelAccess $name
    Check ($now -eq $OriginalAccess[$name]) "the uninstall restored the access on $name (was $($OriginalAccess[$name]), now $now)"
}
foreach ($name in $ShippedOff) {
    $on = ChannelOn $name
    Check ($on -eq $OriginalOn[$name]) "the uninstall left $name as it was (was $($OriginalOn[$name]), now $on)"
}
Check (-not (ChannelOn $gone) -and (ChannelAccess $gone) -eq $goneAccess) "the uninstall put $gone back"
Check (-not (Test-Path 'HKLM:\SOFTWARE\HyperI')) 'the uninstall removed its record of the channels it changed'
$size = (Get-Item $Out).Length
Write-SiteConfig
Msiexec 'i' $First 'install-to-purge.log'
WaitFor { (Get-Service $Service).Status -eq 'Running' -and (Get-Item $Out).Length -gt $size } 60 'a later install runs on a new config and goes on with the records that stayed'
Msiexec 'x' $First 'purge.log' @('PURGE=1')
Check-NoTrace 'a purge'
Check (Select-String -Path 'purge.log' -SimpleMatch -Pattern "Windows uses the service account's profile until it restarts" -Quiet) 'its log says the profile stays until a restart'

# A drive with less than the 200 MB of headroom the state folder needs refuses the install and
# says how much it wants. A copy of the MSI puts the state folder on a 100 MB drive made for the test.
$smallDisk = Join-Path $env:SystemDrive 'hyperi-agent-small.vhd'
$smallMsi = Join-Path $env:SystemDrive 'hyperi-agent-small.msi'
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
    Copy-Item -LiteralPath $First -Destination $smallMsi -Force
    $windowsInstaller = New-Object -ComObject WindowsInstaller.Installer
    $database = $windowsInstaller.OpenDatabase($smallMsi, 1)
    # Type 51 sets a property, before CostFinalize at 1000 works out the folders.
    foreach ($sql in "INSERT INTO ``CustomAction`` (``Action``, ``Type``, ``Source``, ``Target``) VALUES ('SmallState', 51, 'DataState', '${smallLetter}:\state\')",
        'INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES (''SmallState'', 999)') {
        $view = $database.OpenView($sql)
        $view.Execute()
        $view.Close()
        # One view left holds the MSI open, and msiexec then exits 1619.
        [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
    $database.Commit()
    foreach ($object in $database, $windowsInstaller) { [void] [Runtime.InteropServices.Marshal]::FinalReleaseComObject($object) }
    $p = Invoke-Bounded msiexec.exe @('/i', "`"$smallMsi`"", '/qn', '/l*v', 'install-low-space.log') 600 'msiexec /i (install-low-space.log)'
    Check ($p.ExitCode -eq 1603) "an install with 100 MB free for its state fails (exit $($p.ExitCode))"
    $said = "Volume: '${smallLetter}:'; required space: 204,800 KB"
    Check (Select-String -Path 'install-low-space.log' -SimpleMatch -Pattern $said -Quiet) "the log names the drive and the 200 MB it needs ($said)"
    Check (-not (Get-Service $Service -ErrorAction SilentlyContinue)) 'the refused install left no service'
} finally {
    Invoke-Diskpart @("select vdisk file=`"$smallDisk`"", 'detach vdisk')
    Remove-Item -LiteralPath $smallDisk, $smallMsi -Force -ErrorAction SilentlyContinue
}
