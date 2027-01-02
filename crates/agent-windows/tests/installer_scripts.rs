// Project:   hyperi-agent
// File:      crates/agent-windows/tests/installer_scripts.rs
// Purpose:   The installer's scripts under the Windows PowerShell every host has
// Language:  Rust
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

//! The installer's scripts under Windows PowerShell 5.1, without installing anything. The MSI
//! test covers the same scripts in a real install.

#![cfg(windows)]
#![expect(clippy::unwrap_used, reason = "a failed unwrap is the test failing")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn installer() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../installer")
}

/// Runs `script` in Windows PowerShell with `$installer` and an empty folder `$dir` set, and
/// fails the test with what it said when it throws.
fn powershell(script: &str) {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.ps1");
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    // %TEMP% can hold a short name, such as RUNNER~1, which the scripts' own paths spell out.
    let work = fs::canonicalize(&work).unwrap().display().to_string();
    let work = work.trim_start_matches(r"\\?\");
    let head = format!(
        "$ErrorActionPreference = 'Stop'\nSet-StrictMode -Version Latest\n\
         $installer = '{}'\n$dir = '{}'\n",
        installer().display(),
        work
    );
    fs::write(&file, head + script).unwrap();
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Defines the update script's functions without running it.
const UPDATE_FUNCTIONS: &str = r#"
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $installer 'Update-HyperIAgent.ps1'), [ref] $null, [ref] $errors)
foreach ($function in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
$ProductName = 'HyperI Agent'
$ServiceName = 'HyperINoSuchService'
$LoopFailures = 3
function Check([bool] $ok, [string] $what) { if (-not $ok) { throw $what } }
function Set-EventTime([string] $folder, [int] $id, [double] $hoursAgo) {
    $events = Join-Path $folder 'events'
    if (-not (Test-Path $events)) { New-Item -ItemType Directory $events | Out-Null }
    $seconds = [DateTimeOffset]::UtcNow.AddHours(-$hoursAgo).ToUnixTimeSeconds()
    [IO.File]::WriteAllText((Join-Path $events "$id.last"), [string]$seconds)
}
"#;

/// Defines the functions of the script `name` without running it.
fn functions_of(name: &str) -> String {
    UPDATE_FUNCTIONS.replace("Update-HyperIAgent.ps1", name)
}

/// A whole run of the update task, from 1.0.0 to a feed offering 1.0.1, with Windows Installer,
/// the service, the feed and the event log replaced by `$world`. `$world.after` has the listed
/// version, the version on disk and whether the service runs after each call of msiexec, which
/// adds what `$world.cursors` holds to `$world.found` and then writes over the file.
const UPDATE_RUN: &str = r#"
$main = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.TryStatementAst] })[-1]
$run = [scriptblock]::Create($main.Extent.Text.Replace('exit 0', 'return'))
$UtcFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
$TaskPath = '\'; $TaskName = 'none'
function New-World([hashtable] $change) {
    $folder = Join-Path $dir ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $folder | Out-Null
    $new = @{ folder = $folder; listed = [version]'1.0.0'; disk = [version]'1.0.0'; running = $true
        codes = @(0, 0); after = @(); calls = 0; events = @(); minimum = $null; cursors = ''; found = @() }
    foreach ($key in $change.Keys) { $new[$key] = $change[$key] }
    return $new
}
function Get-UpdateSettings { @{ Feed = 'C:\none\latest'; Keys = @(); Channel = 'c'; Ring = 0; StateFolder = $world.folder; HealthWindowSeconds = 0 } }
function New-StagingDirectory {
    $path = Join-Path $world.folder 'staging'
    New-Item -ItemType Directory $path | Out-Null
    $path
}
function Read-SignedFeed([string] $Base) {
    $version = if ($Base -like '*latest') { '1.0.1' } else { '1.0.0' }
    [pscustomobject]@{ version = $version; expires = '2999-01-01T00:00:00Z'; minimum_safe = $world.minimum }
}
function Get-ReleaseMsi { 'C:\none\release.msi' }
function Assert-MsiHash { }
function Get-InstalledVersion { $world.listed }
function Get-ExeVersion { $world.disk }
function Test-ServiceRunning { $world.running }
function Get-ServiceStart { if ($world.running) { (Get-Date).AddMinutes(-30) } }
function Wait-ServiceRunning { $world.running }
function Stop-Service { }
function Start-Service { }
function Start-Sleep { }
function Get-ScheduledTask { }
function Get-AgentEvents { }
function Start-Process {
    $code = $world.codes[$world.calls]
    if ($world.cursors) {
        $world.found += [IO.File]::ReadAllText($world.cursors)
        [IO.File]::WriteAllText($world.cursors, "written after install $($world.calls)")
    }
    if ($world.after.Count -gt $world.calls) {
        $listed, $disk, $running = $world.after[$world.calls]
        $world.listed = [version]$listed; $world.disk = [version]$disk; $world.running = $running
    }
    $world.calls++
    [pscustomobject]@{ ExitCode = $code }
}
function Write-AgentEvent([int] $Id, [string] $Type, [string] $Message) { $world.events += "${Id}: $Message" }
# Runs the task once and returns what it threw, or ''.
function Invoke-Run {
    $StatusFile = Join-Path $world.folder 'update-status.json'
    $WatchFile = Join-Path $world.folder 'update-watch.json'
    $staging = $null; $watching = $false; $locks = New-Object Collections.ArrayList
    try { & $run | Out-Null } catch { return $_.Exception.Message }
    return ''
}
function Get-Status { [IO.File]::ReadAllText((Join-Path $world.folder 'update-status.json')) | ConvertFrom-Json }
"#;

#[test]
fn every_script_parses() {
    powershell(
        r#"
$scripts = @(Get-ChildItem $installer -Filter *.ps1)
if ($scripts.Count -lt 5) { throw "found $($scripts.Count) scripts" }
foreach ($script in $scripts) {
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref] $null, [ref] $errors)
    if ($errors) { throw "$($script.Name): $($errors -join '; ')" }
}
"#,
    );
}

#[test]
fn a_new_release_is_judged_on_what_got_worse() {
    let script = r#"
function Start-Sleep { }
function Get-AgentEvents { if ($case.crash) { [pscustomobject]@{ Id = 7034; TimeCreated = Get-Date; Properties = @([pscustomobject]@{ Value = $ProductName }) } } }
function Test-ServiceRunning { -not $case.down }
$calm = @{ Stopped = $false; Failing = $false; ConfigRefused = $false; SinkFailing = $false }
$cases = @(
    @{ want = '' },
    @{ crash = 1; want = 'terminated unexpectedly' },
    @{ crash = 1; before = 'Failing'; want = '' },
    @{ event = 3; want = 'event 3' },
    @{ event = 3; before = 'Failing'; want = '' },
    @{ event = 30; want = 'event 30' },
    @{ event = 30; before = 'ConfigRefused'; want = '' },
    @{ event = 30; before = 'SinkFailing'; want = 'event 30' },
    @{ event = 31; want = '' },
    @{ event = 10; want = 'event 10' },
    @{ event = 10; before = 'SinkFailing'; want = '' },
    @{ down = 1; want = 'is not running' },
    @{ down = 1; before = 'Failing'; want = 'is not running' },
    @{ down = 1; before = 'ConfigRefused'; want = 'is not running' },
    @{ down = 1; before = 'Stopped'; want = '' },
    @{ down = 1; crash = 1; before = 'Failing'; back = 1; want = '' },
    @{ down = 1; crash = 1; before = 'Failing'; want = 'is not running' }
)
function Wait-ServiceRunning { if ($case.back) { $case.down = 0 }; [bool]$case.back }
$number = 0
foreach ($row in $cases) {
    $case = @{ crash = 0; event = 0; down = 0; back = 0; before = '' }
    foreach ($key in $row.Keys) { $case[$key] = $row[$key] }
    $state = Join-Path $dir (++$number)
    New-Item -ItemType Directory (Join-Path $state 'events') | Out-Null
    $since = Get-Date
    if ($case.event) {
        [IO.File]::WriteAllText((Join-Path $state "events\$($case.event).last"), [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    }
    $before = $calm.Clone()
    if ($case.before) { $before[$case.before] = $true }
    $said = [string](Test-ReleaseHealth $since 0 $before $state)
    $ok = if ($case.want) { $said -like "*$($case.want)*" } else { -not $said }
    Check $ok "case ${number}: wanted '$($case.want)', and it said '$said'"
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn an_earlier_crash_excuses_a_crash_and_never_a_loop() {
    let script = r#"
# A clock that moves 10 s a sleep, with a failure every 60 s until `$sim.left` runs out.
function Get-Date { $sim.now }
function Start-Sleep {
    $sim.now = $sim.now.AddSeconds(10)
    if ($sim.left -eq 0 -or ($sim.now - $sim.start).TotalSeconds % 60) { return }
    $sim.left--
    if ($sim.crash) { $sim.crashes += [pscustomobject]@{ Id = 7031; TimeCreated = $sim.now.AddSeconds(3); Properties = @([pscustomobject]@{ Value = $ProductName }) } }
    if ($sim.stop) { [IO.File]::WriteAllText((Join-Path $state 'events\3.last'), [string]([DateTimeOffset]$sim.now).ToUnixTimeSeconds()) }
}
function Get-AgentEvents { $sim.crashes }
function Test-ServiceRunning { $true }
$before = @{ Stopped = $false; Failing = $true; ConfigRefused = $false; SinkFailing = $false }
$cases = @(
    @{ crash = $true; left = 2; want = '' },
    @{ crash = $true; left = 3; want = '*terminated unexpectedly*3 times*' },
    @{ crash = $true; left = 3; seconds = 180; want = '*terminated unexpectedly*3 times*' },
    @{ stop = $true; left = 2; want = '' },
    @{ stop = $true; left = 3; want = '*event 3*3 times*' },
    @{ crash = $true; stop = $true; left = 2; want = '' },
    @{ crash = $true; stop = $true; left = 3; want = '*3 times*' }
)
$number = 0
foreach ($case in $cases) {
    $state = Join-Path $dir (++$number)
    New-Item -ItemType Directory (Join-Path $state 'events') | Out-Null
    $start = [datetime]::Now
    $sim = @{ start = $start; now = $start; left = $case.left; crash = $case['crash']; stop = $case['stop']; crashes = @() }
    $seconds = if ($case['seconds']) { $case['seconds'] } else { 900 }
    $said = [string](Test-ReleaseHealth $start $seconds $before $state)
    Check ($said -like $case.want) "case ${number}: wanted '$($case.want)', and it said '$said'"
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn an_agent_that_just_crashed_or_started_is_given_time() {
    let script = r#"
# The service gives `$sim.starts` in turn, each in seconds ago, or $null while it does not run.
function Get-ServiceStart {
    $ago, $sim.starts = $sim.starts
    if ($null -ne $ago) { (Get-Date).AddSeconds(-$ago) }
}
function Wait-ServiceRunning { $sim.waits++; $sim.back }
# An agent on its last good config says so some seconds after it starts.
function Start-Sleep { $sim.sleeps++; [IO.File]::WriteAllText((Join-Path $state 'events\30.last'), [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) }
function Get-AgentEvents { if ($sim.crash) { [pscustomobject]@{ Id = 7031; TimeCreated = Get-Date; Properties = @([pscustomobject]@{ Value = $ProductName }) } } }
$cases = @(
    @{ starts = @(3600); stopped = $false; refused = $false; waits = 0; sleeps = 0 },
    @{ starts = @(2); stopped = $false; refused = $true; waits = 0; sleeps = 1 },
    @{ starts = @($null, 1); crash = $true; back = $true; stopped = $false; refused = $true; waits = 1; sleeps = 1 },
    @{ starts = @($null); crash = $true; stopped = $true; refused = $false; waits = 1; sleeps = 0 },
    @{ starts = @($null); stopped = $true; refused = $false; waits = 0; sleeps = 0 }
)
$number = 0
foreach ($case in $cases) {
    $state = Join-Path $dir (++$number)
    New-Item -ItemType Directory (Join-Path $state 'events') | Out-Null
    $sim = @{ starts = $case.starts; back = [bool]$case['back']; crash = [bool]$case['crash']; waits = 0; sleeps = 0 }
    $trouble = Get-Trouble -StateFolder $state
    Check ($trouble.Stopped -eq $case.stopped) "case ${number}: stopped is $($trouble.Stopped)"
    Check ($trouble.ConfigRefused -eq $case.refused) "case ${number}: the refused config is $($trouble.ConfigRefused)"
    Check ($sim.waits -eq $case.waits -and $sim.sleeps -eq $case.sleeps) "case ${number}: $($sim.waits) waits and $($sim.sleeps) sleeps"
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn an_agent_that_is_not_installed_is_stopped_and_has_no_version() {
    let script = r#"
$ProductName = 'HyperI No Such Product'
Check ($null -eq (Get-InstalledVersion)) 'a product that is not installed has a version'
$trouble = Get-Trouble -StateFolder $dir
Check $trouble.Stopped 'a missing service counts as stopped'
Check (-not ($trouble.Failing -or $trouble.ConfigRefused -or $trouble.SinkFailing)) 'nothing else is wrong with it'
Check (-not (Wait-ServiceRunning 0)) 'a missing service runs'
$AgentExe = (Get-Process -Id $PID).Path
Check ((Get-ExeVersion).Major -ge 6) "powershell.exe has version $(Get-ExeVersion)"
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn a_rollback_never_reads_or_writes_through_a_link_in_the_state_folder() {
    let script = r#"
$cursors = Join-Path $dir 'cursors'
New-Item -ItemType Directory $cursors | Out-Null
$file = Join-Path $cursors 'cursors.json'
$copy = Join-Path $dir 'copy'
$other = Join-Path $dir 'other'
[IO.File]::WriteAllText($copy, 'saved')
[IO.File]::WriteAllText($other, 'not ours')

[IO.File]::WriteAllText($file, 'newer')
Assert-NoLink $dir $file
Restore-StateFile $copy $file $dir
Check ([IO.File]::ReadAllText($file) -eq 'saved') 'the file was not put back'

foreach ($name in $file, "$file.rollback") {
    [IO.File]::Delete($name)
    New-Item -ItemType HardLink -Path $name -Value $other | Out-Null
}
$refused = ''
try { Assert-NoLink $dir $file } catch { $refused = $_.Exception.Message }
Check ($refused -like '*hard link*') "a hard link was read: '$refused'"
Restore-StateFile $copy $file $dir
Check ([IO.File]::ReadAllText($file) -eq 'saved') 'the file was not put back over a hard link'
Check ([IO.File]::ReadAllText($other) -eq 'not ours') 'the restore wrote through a hard link'
Check (-not (Test-Path "$file.rollback")) 'the pending file was left behind'

[IO.File]::Delete($file)
Restore-StateFile $copy $file $dir
Check ([IO.File]::ReadAllText($file) -eq 'saved') 'a file the newer release removed was not put back'

$open = [IO.File]::Open($file, 'Open', 'Read', 'ReadWrite, Delete')
try {
    Check (Test-OpenFile $open $file $dir) 'an open file is not itself'
    [IO.File]::Delete($file)
    [IO.File]::WriteAllText($file, 'replaced')
    Check (-not (Test-OpenFile $open $file $dir)) 'a replaced file passed for the one in its place'
} finally { $open.Dispose() }
$taken = Join-Path $dir 'taken'
Copy-StateFile $file $taken $dir
Check ([IO.File]::ReadAllText($taken) -eq 'replaced') 'the file was not copied'
$held = Open-Folder $cursors
try {
    $moved = $true
    try { [IO.Directory]::Move($cursors, "$cursors.moved") } catch { $moved = $false }
    Check (-not $moved) 'a folder held open was renamed'
} finally { $held.Dispose() }

$elsewhere = Join-Path $dir 'elsewhere'
New-Item -ItemType Directory $elsewhere | Out-Null
[IO.File]::WriteAllText((Join-Path $elsewhere 'cursors.json'), 'not ours')
[IO.Directory]::Move($cursors, "$cursors.real")
New-Item -ItemType Junction -Path $cursors -Value $elsewhere | Out-Null
$refused = ''
try { Assert-NoLink $dir $file } catch { $refused = $_.Exception.Message }
Check ($refused -like '*link or junction*') "the look at the path said '$refused'"
$refused = ''
try { Restore-StateFile $copy $file $dir } catch { $refused = $_.Exception.Message }
Check ($refused -like '*link or junction*') "the restore said '$refused'"
Check ([IO.File]::ReadAllText((Join-Path $elsewhere 'cursors.json')) -eq 'not ours') 'the restore wrote through a junction'
$leaked = Join-Path $dir 'leaked'
$refused = ''
try { Copy-StateFile $file $leaked $dir } catch { $refused = $_.Exception.Message }
Check ($refused -like '*link or junction*') "the copy said '$refused'"
Check (-not (Test-Path $leaked)) 'a file behind a junction was copied'
[IO.Directory]::Delete($cursors)
[IO.Directory]::Move("$cursors.real", $cursors)

foreach ($name in 'last-good-config.yaml', 'last-good-policy.json') { [IO.File]::WriteAllText((Join-Path $dir $name), 'kept') }
$names = @(Get-StateFiles @{ StateFolder = $dir } | Split-Path -Leaf) -join ' '
Check ($names -eq 'cursors.json last-good-config.yaml last-good-policy.json') "a rollback keeps only $names"
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn a_registration_keeps_the_sites_feed_and_drops_the_space_the_msi_adds() {
    let script = r#"
$SettingsFile = Join-Path $dir 'update-settings.json'
$DefaultHealthWindowSeconds = 900
$Channel = 'release'; $Ring = ''; $StateFolder = 'C:\state\.'
$DefaultFeed = 'https://example.invalid/latest'; $DefaultUpdateKey = @('AAAA')
foreach ($case in @(@{ feed = ' '; key = ''; want = '' }, @{ feed = 'D:\feed\ '; key = 'BBBB'; want = 'D:\feed\' }, @{ feed = ' '; key = ''; want = 'D:\feed\' })) {
    $Feed = $case.feed; $UpdateKey = @($case.key)
    Save-UpdateSettings
    $settings = [IO.File]::ReadAllText($SettingsFile) | ConvertFrom-Json
    Check ($settings.feed -eq $case.want) "'$($case.feed)' was saved as '$($settings.feed)'"
}
Check (@($settings.keys) -contains 'BBBB') 'the key of the site was lost'
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn trouble_before_an_install_is_a_failure_in_the_last_day_or_an_outage_still_open() {
    let script = r#"
function Get-AgentEvents { }
# (event id, hours ago) pairs, then whether the service and the sink count as failing.
$cases = @(
    @{ events = @(); failing = $false; sink = $false },
    @{ events = @(, @(3, 20)); failing = $true; sink = $false },
    @{ events = @(, @(3, 30)); failing = $false; sink = $false },
    @{ events = @(, @(10, 1)); failing = $false; sink = $true },
    @{ events = @(@(10, 1), @(11, 2)); failing = $false; sink = $true },
    @{ events = @(@(10, 12), @(11, 11)); failing = $false; sink = $false },
    @{ events = @(, @(10, 30)); failing = $false; sink = $false },
    @{ events = @(, @(10, 5)); started = 3; failing = $false; sink = $false },
    @{ events = @(, @(10, 2)); started = 3; failing = $false; sink = $true },
    @{ events = @(, @(10, 1)); started = 0.5; failing = $false; sink = $true }
)
function Get-ServiceStart { if ($case['started']) { (Get-Date).AddHours(-$case.started) } }
$number = 0
foreach ($case in $cases) {
    $state = Join-Path $dir (++$number)
    foreach ($event in $case.events) { Set-EventTime $state $event[0] $event[1] }
    $trouble = Get-Trouble -StateFolder $state
    Check ($trouble.Failing -eq $case.failing) "case ${number}: failing is $($trouble.Failing)"
    Check ($trouble.SinkFailing -eq $case.sink) "case ${number}: the sink failing is $($trouble.SinkFailing)"
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn a_release_whose_rollback_was_tried_is_not_installed_again() {
    let script = r#"
# The new release's service stops, so each case is rolled back. `second` is what the rollback leaves.
$cases = @(
    @{ what = 'a rollback that works'; code = 0; second = @('1.0.0', '1.0.0', $true); state = 'rolled_back'; below = $true; said = '44: Rolled 1.0.1 back' },
    @{ what = 'one that ends at the next restart'; code = 3010; second = @('1.0.0', '1.0.1', $true); state = 'current'; below = $false; said = '44: *next restart' },
    @{ what = 'one whose service does not start'; code = 0; second = @('1.0.0', '1.0.0', $false); state = 'rolled_back'; below = $true; said = '40: *service does not run' },
    @{ what = 'one that ends at a restart with no service'; code = 3010; second = @('1.0.0', '1.0.0', $false); state = 'rolled_back'; below = $true; said = '40: *service does not run' },
    @{ what = 'one that leaves the new program'; code = 0; second = @('1.0.0', '1.0.1', $true); state = 'current'; below = $false; said = '40: *left the program at 1.0.1' },
    @{ what = 'one Windows Installer refuses'; code = 1603; second = @('1.0.1', '1.0.1', $true); state = 'current'; below = $false; said = '40: *exited 1603' }
)
foreach ($case in $cases) {
    $world = New-World @{ codes = @(0, $case.code); after = @(@('1.0.1', '1.0.1', $false), $case.second); minimum = '1.0.1' }
    $folder = Join-Path $world.folder 'cursors'
    New-Item -ItemType Directory $folder | Out-Null
    $world.cursors = Join-Path $folder 'cursors.json'
    [IO.File]::WriteAllText($world.cursors, 'kept')
    $threw = Invoke-Run
    $what = "$($case.what): '$threw' $($world.events -join ' | ')"
    Check (($world.found -join ' ') -eq 'kept kept') "$what went back to a release that found '$($world.found -join ' ')'"
    Check ([bool]$threw -eq ($case.said -like '40*')) "$what threw or not"
    Check (@($world.events | Where-Object { $_ -like "$($case.said)*" }).Count -eq 1) "$what lacks $($case.said)"
    foreach ($time in 'then', 'at the next run') {
        $status = Get-Status
        Check ($status.state -eq $case.state) "$what has state $($status.state) $time"
        Check ($status.below_minimum_safe -eq $case.below) "$what has below $($status.below_minimum_safe) $time"
        if ($world.listed -eq '1.0.1') { break }
        Check ($status.rolled_back_from -eq '1.0.1') "$what was not recorded as rolled back $time"
        Check ((Invoke-Run) -eq '' -and $world.calls -eq 2) "$what installed the release again"
    }
    if ($world.listed -eq '1.0.1') { Check ($status.rolled_back_from -eq '1.0.1') "$what was not recorded as rolled back" }
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{UPDATE_RUN}{script}"));
}

#[test]
fn event_41_names_what_was_not_checked() {
    let script = r#"
$cases = @(
    @{ what = 'a calm agent'; want = '41: Installed 1.0.1 over 1.0.0.' },
    @{ what = 'a stopped agent'; running = $false; want = '41: *was not watched.' },
    @{ what = 'a crash and an outage'; events = 3, 10; want = '41: *crash check was loosened*3 or more*Not checked*: a failing sink.' },
    @{ what = 'an install that ends at a restart'; code = 3010; want = '41: *at the next restart*' }
)
foreach ($row in $cases) {
    $case = @{ running = $true; events = @(); code = 0 }
    foreach ($key in $row.Keys) { $case[$key] = $row[$key] }
    $world = New-World @{ running = $case.running; codes = @(, $case.code); after = @(, @('1.0.1', '1.0.1', $case.running)) }
    foreach ($id in $case.events) { Set-EventTime $world.folder $id 1 }
    $threw = Invoke-Run
    $said = $world.events -join ' | '
    Check (-not $threw -and $said -like $case.want) "$($case.what): '$threw' $said"
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{UPDATE_RUN}{script}"));
}

#[test]
fn a_failed_install_puts_back_the_settings_its_registration_replaced() {
    let script = r#"
$SettingsFile = Join-Path $dir 'update-settings.json'
$ReplacedFile = "$SettingsFile.replaced"
$StatusFile = Join-Path $dir 'update-status.json'
$WatchFile = Join-Path $dir 'update-watch.json'
$TaskPath = '\'; $TaskName = 'none'
$tasks = @{ removed = 0; state = 'Ready' }
function Unregister-ScheduledTask { $tasks.removed++ }
function Get-ScheduledTask { [pscustomobject]@{ State = $tasks.state } }
# What the settings hold before the registration, or $null for none, whether it was reached, and
# whether the staging folder stays, as it does for a run that is still going.
$cases = @(
    @{ before = '{"feed":"old"}'; reached = $true; state = 'Ready'; want = '{"feed":"old"}'; removed = 0; kept = $true },
    @{ before = $null; reached = $true; state = 'Ready'; want = $null; removed = 1; kept = $false },
    @{ before = $null; reached = $true; state = 'Running'; want = $null; removed = 1; kept = $true },
    @{ before = '{"feed":"old"}'; reached = $false; state = 'Ready'; want = '{"feed":"old"}'; removed = 0; kept = $true }
)
foreach ($case in $cases) {
    foreach ($file in $SettingsFile, $ReplacedFile) { [IO.File]::Delete($file) }
    $tasks.removed = 0
    $tasks.state = $case.state
    if ($case.before) { [IO.File]::WriteAllText($SettingsFile, $case.before) }
    $staging = Join-Path $dir 'staging'
    New-Item -ItemType Directory $staging -Force | Out-Null
    [IO.File]::WriteAllText($WatchFile, (@{ version = '0.9.0'; staging = $staging } | ConvertTo-Json))
    if ($case.reached) {
        Save-ReplacedSettings
        [IO.File]::WriteAllText($SettingsFile, '{"feed":"new"}')
    }
    Undo-Registration
    $what = "before '$($case.before)', reached $($case.reached), $($tasks.state)"
    $now = if (Test-Path $SettingsFile) { [IO.File]::ReadAllText($SettingsFile) }
    Check ($now -eq $case.want) "${what}: the settings are '$now'"
    Check ($tasks.removed -eq $case.removed) "${what}: the task was removed $($tasks.removed) times"
    Check (-not (Test-Path $ReplacedFile)) "${what}: the copy was left behind"
    foreach ($path in $WatchFile, $staging) {
        Check ((Test-Path $path) -eq $case.kept) "${what}: $path is there: $(Test-Path $path)"
    }
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn a_release_is_found_beside_its_feed_or_below_a_feed_at_the_top() {
    let script = r#"
foreach ($case in @(
        @{ feed = 'https://a.example/hyperi-agent/windows/latest'; want = 'https://a.example/hyperi-agent/windows/v1.0.0' },
        @{ feed = 'https://a.example/latest/'; want = 'https://a.example/v1.0.0' },
        @{ feed = 'https://a.example'; want = 'https://a.example/v1.0.0' },
        @{ feed = 'https://a.example/'; want = 'https://a.example/v1.0.0' },
        @{ feed = 'C:\feeds\latest\'; want = 'C:\feeds\v1.0.0' },
        @{ feed = '\\files\feeds\latest'; want = '\\files\feeds\v1.0.0' },
        @{ feed = '\\files\feeds'; want = '\\files\feeds\v1.0.0' },
        @{ feed = 'C:\'; want = 'C:\v1.0.0' })) {
    $found = Get-ReleaseBase $case.feed '1.0.0'
    Check ($found -eq $case.want) "$($case.feed) gives $found"
}
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn a_run_windows_ended_is_told_once_and_its_staging_folder_removed() {
    let script = r#"
foreach ($case in @(@{ text = 'whole'; want = '40: *watched 0.9.0*' }, @{ text = ''; want = '40: *watched a release*' })) {
    $world = New-World @{ after = @(, @('1.0.1', '1.0.1', $true)) }
    $left = Join-Path $world.folder 'left'
    New-Item -ItemType Directory $left | Out-Null
    $watch = Join-Path $world.folder 'update-watch.json'
    $text = if ($case.text) { @{ version = '0.9.0'; staging = $left } | ConvertTo-Json } else { '' }
    [IO.File]::WriteAllText($watch, $text)
    $threw = Invoke-Run
    $said = $world.events -join ' | '
    Check (-not $threw) "it threw '$threw'"
    Check ($said -like "$($case.want)41: Installed 1.0.1*") "it said $said"
    Check (-not (Test-Path $watch)) 'the watch file was left behind'
    if ($case.text) { Check (-not (Test-Path $left)) 'the staging folder was left behind' }
}
$world = New-World @{}
$watch = Join-Path $world.folder 'update-watch.json'
[IO.File]::WriteAllText($watch, '{}')
function Get-UpdateSettings { throw 'no settings' }
$threw = Invoke-Run
Check ($threw -eq 'no settings') "it threw '$threw'"
Check (Test-Path $watch) 'a run without settings lost what the last one left'
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{UPDATE_RUN}{script}"));
}

#[test]
fn a_state_file_reached_through_a_link_is_neither_copied_nor_written() {
    let script = r#"
$state = Join-Path $dir 'state'
$elsewhere = Join-Path $dir 'other\state\cursors'
New-Item -ItemType Directory $state, $elsewhere | Out-Null
[IO.File]::WriteAllText((Join-Path $elsewhere 'cursors.json'), 'not ours')
New-Item -ItemType Junction -Path (Join-Path $state 'cursors') -Value $elsewhere | Out-Null
$file = Join-Path $state 'cursors\cursors.json'
$copy = Join-Path $dir 'copy'
# The look at the path is passed, as when the link is put there after it.
function Assert-NoLink { }
$refused = ''
try { Copy-StateFile $file $copy $state } catch { $refused = $_.Exception.Message }
Check ($refused -like '*through a link*') "the copy said '$refused'"
Check (-not (Test-Path $copy)) 'a copy was made'
[IO.File]::WriteAllText($copy, 'saved')
$refused = ''
try { Restore-StateFile $copy $file $state } catch { $refused = $_.Exception.Message }
Check ($refused -like '*through a link*') "the restore said '$refused'"
Check ([IO.File]::ReadAllText((Join-Path $elsewhere 'cursors.json')) -eq 'not ours') 'the restore wrote through the link'
"#;
    powershell(&format!("{UPDATE_FUNCTIONS}{script}"));
}

#[test]
fn a_config_an_untrusted_account_owns_is_set_aside_and_a_new_one_written() {
    powershell(
        r#"
$script = Join-Path $installer 'Write-AgentConfig.ps1'
foreach ($case in @(
        @{ owner = '*S-1-5-32-544'; kept = $true },
        @{ owner = '*S-1-5-32-545'; kept = $false },
        @{ owner = '*S-1-5-32-545'; hidden = $true; kept = $false },
        @{ owner = '*S-1-5-32-545'; shut = $true; kept = $false },
        @{ link = "$env:SystemRoot\System32"; kept = $false })) {
    $folder = Join-Path $dir ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $folder | Out-Null
    $config = Join-Path $folder 'agent.yaml'
    if ($case['link']) {
        New-Item -ItemType Junction -Path $config -Value $case.link | Out-Null
    } else {
        [IO.File]::WriteAllText($config, 'theirs')
        & icacls.exe $config /setowner $case.owner | Out-Null
        if ($LASTEXITCODE) { throw "icacls exited $LASTEXITCODE" }
        if ($case['hidden']) { [IO.File]::SetAttributes($config, 'Hidden') }
        # The owner can't be read either.
        if ($case['shut']) { & icacls.exe $config /deny '*S-1-1-0:(RC)' | Out-Null }
    }
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script -Path $config -Endpoint 'https://intake.example/ingest'
    if ($LASTEXITCODE) { throw "the script exited $LASTEXITCODE for $($case['owner'])$($case['link'])" }
    if (Get-ChildItem $folder -Filter '*.new') { throw 'the pending config was left behind' }
    $aside = @(Get-ChildItem $folder -Force -Filter 'agent.yaml.*.untrusted')
    $kept = [IO.File]::ReadAllText($config) -eq 'theirs'
    if ($kept -ne $case.kept -or $aside.Count -ne [int](-not $case.kept)) { throw "$($case['owner'])$($case['link']): kept $kept, set aside $($aside.Count)" }
    # By its own name, as a recursive delete would follow it.
    if ($case['link']) { [IO.Directory]::Delete($aside[0].FullName) }
}
"#,
    );
}

#[test]
fn a_channel_that_fails_leaves_the_rest_their_turn() {
    let script = r#"
$done = @{}
ForEachChannel @('one', 'two', 'three') {
    param($name)
    if ($name -eq 'two') { throw 'access denied' }
    $done[$name] = $true
}
Check ($done.Count -eq 2 -and $done['three']) "changed $($done.Keys -join ' ')"
"#;
    powershell(&format!(
        "{}{script}",
        functions_of("Set-ChannelAccess.ps1")
    ));
}

#[test]
fn an_uninstall_leaves_what_may_be_the_only_copy_of_a_record_and_follows_no_link() {
    let script = r#"
function Check([bool] $ok, [string] $what) { if (-not $ok) { throw $what } }
$sid = 'S-1-5-32-546'
$script = Join-Path $installer 'Remove-AgentData.ps1'
function Remove-Data([string] $data, [string] $purge) {
    (& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script -Data "$data\." -Sid $sid -Purge "$purge ") -join "`n"
    if ($LASTEXITCODE) { throw "the script exited $LASTEXITCODE" }
}
function Add-Data([string] $data) {
    foreach ($name in 'agent.yaml', 'state\agent.log', 'state\cursors\cursors.json') { Add-Text "$data\$name" 'x' }
    Add-Text "$data\state\spool\1.q" ''
    foreach ($name in $records) { Add-Text "$data\$name" 'x' }
    # As the MSI sets them: neither folder takes the access of the one above.
    foreach ($folder in $data, "$data\state") {
        & icacls.exe $folder /inheritance:r /grant '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' "*${sid}:(OI)(CI)(M)" | Out-Null
        if ($LASTEXITCODE) { throw "icacls exited $LASTEXITCODE" }
    }
}
function HasAccess([string] $path) {
    $rules = [IO.File]::GetAccessControl($path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $rules = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })
    $rules.Count -eq 1 -and $rules[0].AccessControlType -eq 'Allow' -and $rules[0].FileSystemRights.HasFlag([Security.AccessControl.FileSystemRights]::Modify)
}
function Add-Text([string] $path, [string] $text) {
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    [IO.File]::WriteAllText($path, $text)
}
function Get-Files([string] $data) { (Get-ChildItem $data -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName.Substring($data.Length + 1) } | Sort-Object) -join ' ' }

# A site can put its state_dir or a file sink's output inside the agent's own folders.
$records = @('out.ndjson', 'state\out.ndjson', 'state\rejects.ndjson.1', 'state\site\spool\0.q', 'state\spool\0.q')
$data = Join-Path $dir 'HyperI\Agent'
Add-Data $data
# The service's account can put a link in its own folder.
$theirs = Join-Path $dir 'theirs'
Add-Text "$theirs\secret.txt" 'x'
New-Item -ItemType Junction -Path "$data\state\link" -Value $theirs | Out-Null
$said = Remove-Data $data ''
Check (Test-Path "$theirs\secret.txt") "it went through the link: $said"
Check (-not (Test-Path "$data\state\link")) "the link stays: $said"
Check ((Get-Files $data) -eq ($records -join ' ')) "left $(Get-Files $data): $said"
Check ($said -like '*5 file(s) may hold records*spool\0.q*') "said $said"
# A later install's service has the same account, and reads a config put there before it.
Add-Text "$data\agent.yaml" 'x'
foreach ($name in $records + 'agent.yaml') { Check (HasAccess "$data\$name") "the account lost its access to $name" }
$said = Remove-Data $data '1'
Check (-not (Test-Path (Split-Path $data))) "a purge left $(Get-Files $data): $said"

$real = Join-Path $dir 'real'
Add-Data "$real\Agent"
$before = Get-Files $real
New-Item -ItemType Junction -Path (Join-Path $dir 'link') -Value $real | Out-Null
$said = Remove-Data (Join-Path $dir 'link\Agent') '1'
Check ((Get-Files $real) -eq $before) "through the link it left $(Get-Files $real): $said"
Check ($said -like '*link is a link*') "said $said"
Check (Test-Path (Join-Path $dir 'link')) 'the link itself was removed'
[IO.Directory]::Delete((Join-Path $dir 'link'))

# The MSI runs a copy it leaves in the install folder.
$copy = Join-Path $dir 'Programs\HyperI\Agent\uninstall.ps1'
Add-Text $copy ([IO.File]::ReadAllText($script))
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $copy -Copy -Data "$dir\none\Agent" -Sid $sid
if ($LASTEXITCODE) { throw "the script exited $LASTEXITCODE" }
Check (-not (Test-Path (Join-Path $dir 'Programs\HyperI'))) 'the copy or its folder was left'
Check (Test-Path (Join-Path $dir 'Programs')) 'a folder that is not ours was removed'
"#;
    powershell(script);
}

#[test]
fn a_folder_being_emptied_cannot_be_moved_or_followed_elsewhere() {
    let script = r#"
$Purge = '1'
$script:kept = @()
$theirs = Join-Path $dir 'theirs'
$state = Join-Path $dir 'Agent\state'
New-Item -ItemType Directory $theirs, $state | Out-Null
[IO.File]::WriteAllText("$theirs\secret.txt", 'x')
[IO.File]::WriteAllText("$state\agent.log", 'x')

# Each look at a link comes while the folder it is in is being emptied.
$world = @{ moved = @(); looks = 0 }
function IsLink($item) {
    $world.looks++
    foreach ($folder in $state, (Split-Path $state)) {
        try { [IO.Directory]::Move($folder, "$folder.moved"); $world.moved += $folder } catch { Write-Verbose $_.Exception.Message }
    }
    $false
}
Clear-Folder (New-Object IO.DirectoryInfo $state)
Check ($world.looks -eq 1 -and $world.moved.Count -eq 0) "looked $($world.looks) times and moved $($world.moved)"
Check (@(Get-ChildItem $state -Force).Count -eq 0) 'a file was left'

# The link comes after the look for one.
function IsLink($item) { $false }
[IO.Directory]::Delete($state)
New-Item -ItemType Junction -Path $state -Value $theirs | Out-Null
$said = Clear-Folder (New-Object IO.DirectoryInfo (Split-Path $state)) 6>&1
Check ("$said" -like '*was not removed: it led to*theirs through a link*') "said $said"
Check ((Get-ChildItem $theirs -Force).Name -eq 'secret.txt') 'it went through the link'
"#;
    powershell(&format!("{}{script}", functions_of("Remove-AgentData.ps1")));
}

#[test]
fn iis_log_folders_come_from_its_config_and_a_drive_or_share_gets_no_access() {
    let script = r#"
$logs = Join-Path $dir 'logs'
New-Item -ItemType Directory $logs | Out-Null
$config = @"
<configuration><system.applicationHost>
  <log centralLogFileMode="Site"><centralBinaryLogFile directory="C:\binary" /><centralW3CLogFile directory="$logs\" /></log>
  <sites>
    <site name="one" id="1"><logFile directory="$($logs.ToUpper())" /></site>
    <site name="two" id="2"><logFile directory="D:\" /></site>
    <site name="three" id="3"><logFile directory="\\server\share\logs" /></site>
    <site name="four" id="4"><logFile enabled="false" /></site>
    <site name="five" id="5"><logFile directory="$logs\..\linked" /></site>
    <siteDefaults><logFile logFormat="W3C" directory="%SystemDrive%\hyperi-no-such-folder" /></siteDefaults>
  </sites>
</system.applicationHost></configuration>
"@
New-Item -ItemType Junction -Path (Join-Path $dir 'linked') -Value $env:SystemRoot | Out-Null
$found = @(Get-LogFolders $config)
Check ($found.Count -eq 5) "found $($found -join ' | ')"
$granted = @($found | Where-Object { -not (Get-Refusal $_) })
Check ($granted.Count -eq 1 -and $granted[0] -eq $logs) "granted $($granted -join ' | ')"
foreach ($case in @(@{ at = 'D:'; why = '*top of a drive' }, @{ at = '\\server\share\logs'; why = '*local drive' }, @{ at = 'C:\hyperi-no-such-folder'; why = '*not exist yet' }, @{ at = 'C:Windows'; why = '*local drive' }, @{ at = (Join-Path $dir 'linked\System32'); why = '*through the link*' })) {
    Check ((Get-Refusal $case.at) -like $case.why) "$($case.at): $(Get-Refusal $case.at)"
}
foreach ($top in 'C:\.', 'C:\Windows\..') {
    $config = "<configuration><system.applicationHost><sites><site><logFile directory=`"$top`" /></site></sites></system.applicationHost></configuration>"
    Check ((Get-LogFolders $config) -contains 'C:') "$top is $(Get-LogFolders $config)"
}
[IO.Directory]::Delete((Join-Path $dir 'linked'))
"#;
    powershell(&format!("{}{script}", functions_of("Set-IisAccess.ps1")));
}

#[test]
fn iis_access_is_recorded_and_revoked_and_a_sites_own_entry_is_kept() {
    let script = r#"
$Icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
$Sid = 'S-1-5-32-546'
$logs = Join-Path $dir 'logs'
$theirs = Join-Path $dir 'theirs'
$first, $second, $linked = 'W3SVC1', 'W3SVC2', 'W3SVC9' | ForEach-Object { Join-Path $logs $_ }
New-Item -ItemType Directory $first, $theirs | Out-Null
New-Item -ItemType Junction -Path $linked -Value $theirs | Out-Null
& $Icacls $theirs /grant "*${Sid}:(R)" | Out-Null
$name = 'Software\HyperIAgentTest-' + [guid]::NewGuid().ToString('N')
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($name)
try {
    Check ((Get-SiteFolders $logs) -join ' ' -eq $first) "sites: $(Get-SiteFolders $logs)"
    foreach ($path in $logs, $first, $theirs) { Add-Entry $key $path '(OI)(CI)(RX)' }
    Check ((Test-Entry $logs) -and (Test-Entry $first)) 'no entry was added'
    Check (($key.GetValueNames() | Sort-Object) -join '|' -eq "$logs|$first") "recorded $($key.GetValueNames() -join '|')"

    New-Item -ItemType Directory $second | Out-Null
    & $Icacls $second /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' "*$([Security.Principal.WindowsIdentity]::GetCurrent().User):(OI)(CI)F" | Out-Null

    # A site added since the grant has an entry of its own that was never recorded.
    & $Icacls $second /grant "*${Sid}:(RX)" | Out-Null
    Remove-Entries $key
    foreach ($path in $logs, $first, $second) { Check (-not (Test-Entry $path)) "an entry is left on $path" }
    Check (Test-Entry $theirs) "the site's own entry is gone"
    Check ($key.ValueCount -eq 0) "left recorded: $($key.GetValueNames() -join '|')"
} finally {
    $key.Dispose()
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($name)
    [IO.Directory]::Delete($linked)
}
"#;
    powershell(&format!("{}{script}", functions_of("Set-IisAccess.ps1")));
}
