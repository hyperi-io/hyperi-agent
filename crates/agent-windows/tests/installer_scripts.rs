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
    let head = format!(
        "$ErrorActionPreference = 'Stop'\nSet-StrictMode -Version Latest\n\
         $installer = '{}'\n$dir = '{}'\n",
        installer().display(),
        work.display()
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
const UPDATE_FUNCTIONS: &str = r"
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $installer 'Update-HyperIAgent.ps1'), [ref] $null, [ref] $errors)
foreach ($function in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
$ProductName = 'HyperI Agent'
$ServiceName = 'HyperINoSuchService'
function Check([bool] $ok, [string] $what) { if (-not $ok) { throw $what } }
";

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
function Get-AgentEvents { if ($case.crash) { [pscustomobject]@{ Id = 7034; Properties = @([pscustomobject]@{ Value = $ProductName }) } } }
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
    @{ event = 10; want = 'event 10' },
    @{ event = 10; before = 'SinkFailing'; want = '' },
    @{ down = 1; want = 'is not running' },
    @{ down = 1; before = 'ConfigRefused'; want = 'is not running' },
    @{ down = 1; before = 'Stopped'; want = '' }
)
$number = 0
foreach ($row in $cases) {
    $case = @{ crash = 0; event = 0; down = 0; before = '' }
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
fn an_agent_that_is_not_installed_is_stopped_and_has_no_version() {
    let script = r#"
$ProductName = 'HyperI No Such Product'
Check ($null -eq (Get-InstalledVersion)) 'a product that is not installed has a version'
$trouble = Get-Trouble 900 $dir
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
