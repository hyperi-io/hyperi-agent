# Project:   hyperi-agent
# File:      installer/test-msi-update.ps1
# Purpose:   The update task: what it refuses, waits for, installs and rolls back
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# test-msi.ps1 runs it, with its own helpers and settings in scope.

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
    $script:restart = (Get-Date).AddSeconds(15)
    return $before
}

# Whether the task has run since `$before`. Task Scheduler on Windows Server 2022 drops a start made
# within about a minute of the task's last run, whatever its settings, so a task that has not run in
# 15 s is started again.
function Test-UpdateTaskRan($before) {
    if ((Get-ScheduledTaskInfo -TaskPath '\HyperI\' -TaskName 'Agent update').LastRunTime -ne $before) { return $true }
    if ((Get-Date) -gt $script:restart) {
        Write-Host 'retry: starting the task again'
        Start-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update'
        $script:restart = (Get-Date).AddSeconds(15)
    }
    return $false
}

function Wait-UpdateTask($before) {
    WaitFor {
        (Test-UpdateTaskRan $before) -and (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update').State -eq 'Ready'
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
Msiexec 'i' $First 'install-agent.log'
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs with no update task'
$running = (Get-CimInstance Win32_Service -Filter "Name='$Service'").ProcessId
Msiexec 'i' $First 'install-task.log' @('ADDLOCAL=UpdateTask', "UPDATEFEED=$siteFeed", "UPDATEKEY=$modulus", 'UPDATERING=50')
Check ((Get-CimInstance Win32_Service -Filter "Name='$Service'").ProcessId -eq $running) 'the update task is added with the service left running'
Check (-not (Select-String -Path 'install-task.log' -SimpleMatch -Pattern 'ActionStart(Name=WaitForExe' -Quiet)) 'and with no wait for the exe'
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

# An upgrade that fails after its registration puts back the settings it replaced. With the config
# gone, a plain http ENDPOINT fails the config write, which comes later.
$configKeep = Join-Path $env:SystemDrive 'hyperi-agent-config.keep'
Copy-Item -LiteralPath (Join-Path $Data 'agent.yaml') $configKeep
Remove-Item -LiteralPath (Join-Path $Data 'agent.yaml')
$p = Invoke-Bounded msiexec.exe @('/i', "`"$Second`"", '/qn', '/l*v', 'upgrade-fails-registered.log', 'UPDATERING=7', 'ENDPOINT=http://intake.example/ingest') 600 'msiexec /i (upgrade-fails-registered.log)'
Check ($p.ExitCode -eq 1603) "an upgrade that fails after its registration exits 1603 (exit $($p.ExitCode))"
Check ((Get-Content -Raw $SettingsFile) -eq $settingsBefore) 'the failed upgrade put back the update settings'
Check ([bool](Get-ScheduledTask -TaskPath '\HyperI\' -TaskName 'Agent update' -ErrorAction SilentlyContinue)) 'the failed upgrade kept the update task'
Check (-not (Test-Path "$SettingsFile.replaced")) 'no copy of the settings is left'
Copy-Item -LiteralPath $configKeep (Join-Path $Data 'agent.yaml')
Remove-Item -LiteralPath $configKeep
Start-Service $Service -ErrorAction SilentlyContinue
WaitFor { (Get-Service $Service).Status -eq 'Running' } 60 'the service runs after the failed upgrade'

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
    WaitFor { (Test-UpdateTaskRan $before) -and (Get-AgentVersion) -eq $SecondVersion -and (Get-Service $Service -ErrorAction SilentlyContinue).Status -eq 'Running' } 600 "the task installs $SecondVersion for bucket 0"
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

# The exe stays held for 3 s after the service stops, and the install waits for it, not a restart.
$holder = Start-Job -ArgumentList $Service, $Bin {
    param($service, $exe)
    'ready'
    $until = (Get-Date).AddSeconds(120)
    while ((Get-Service $service).Status -ne 'Stopped') {
        if ((Get-Date) -gt $until) { return 'the service never stopped' }
        Start-Sleep -Milliseconds 10
    }
    $file = [IO.File]::Open($exe, 'Open', 'Read', 'Read')
    Start-Sleep 3
    $file.Close()
    'held'
}
WaitFor { (Receive-Job $holder -Keep) -contains 'ready' } 60 'the job that holds the exe has started'
Msiexec 'i' $First 'downgrade-again.log' @('ALLOWDOWNGRADE=1')
Check (Select-String -Path 'downgrade-again.log' -SimpleMatch -Pattern 'ActionStart(Name=WaitForExe' -Quiet) 'the install waits for the exe'
$held = @(Receive-Job $holder -Wait -AutoRemoveJob)[-1]
Check ($held -eq 'held') "the exe was held as the install replaced it ($held)"

# A rollback Windows Installer refuses leaves the newer release installed and running. The first
# release stands in for the installed one, published with a file that is not an MSI. The agent
# crashes as the task starts, and Windows starts it again 60 s later, so the task waits for it and
# still watches the release. A crash loosens the check of every later update for a day.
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
Stop-Process -Name hyperi-agent -Force
$before = Start-UpdateTask
WaitFor { (Test-UpdateTaskRan $before) -and (Get-AgentVersion) -eq $SecondVersion -and (Get-Service $Service -ErrorAction SilentlyContinue).Status -eq 'Running' } 600 "the task installs $SecondVersion again"
$waited = [int]((Get-Date) - $started).TotalSeconds
Check ($waited -ge 60) "the task waited for the crashed service before it installed ($waited s)"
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
