# Project:   hyperi-agent
# File:      scripts/windows-check.ps1
# Purpose:   The Windows half of windows-check.sh: extracts the copied tree, runs clippy and nextest
# Language:  PowerShell
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Each run extracts into a new folder under -Work and shares one target dir there, so builds stay incremental.

param([string] $Work, [string] $Run)

$ErrorActionPreference = 'Continue'
$env:CARGO_INCREMENTAL = '0'
# GitHub's runner has a short %TEMP%, C:\Users\RUNNER~1, which .NET spells out in the paths it returns.
$env:TEMP = $env:TMP = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($env:TEMP).ShortPath
$env:CARGO_TARGET_DIR = Join-Path $Work 'hyperi-agent\target'
$src = Join-Path $Work $Run
$tar = Join-Path $HOME "$Run.tar"
New-Item -ItemType Directory -Force $src | Out-Null
# -m: extraction time as mtime, so the shared target never reuses a newer build of older sources.
tar -xmf $tar -C $src
if ($LASTEXITCODE) {
    "FAILED on ${env:COMPUTERNAME}: the copied tree did not extract"
    exit 1
}
Remove-Item -LiteralPath $tar, $PSCommandPath -Force
Set-Location $src
# sshd leaves a dropped session's processes running, so each step ends once its sshd is gone.
$up = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
while ($up -and $up.Name -notlike 'sshd*') { $up = Get-CimInstance Win32_Process -Filter "ProcessId=$($up.ParentProcessId)" }
$sshd = if ($up) { Get-Process -Id $up.ProcessId }
# One run at a time, as another's build would replace the binaries this one tests.
$turn = New-Object System.Threading.Mutex($false, 'Global\hyperi-agent-check')
try {
    while (-not $turn.WaitOne(1000)) {
        if ($sshd -and $sshd.HasExited) { exit 1 }
    }
}
catch [System.Threading.AbandonedMutexException] {
    'the last run ended without giving up its turn'
}
# A build of every target takes about 10 GB, and old ones stay in the target dir until cleaned.
$free = (Get-PSDrive (Split-Path $Work -Qualifier).TrimEnd(':')).Free / 1GB
if ($free -lt 40) {
    "{0:n0} GB free, so the old builds go" -f $free
    cargo clean --profile dev
}
$failed = @()
# The MSI's scripts run in CI alone, so a mistake in their syntax would show only there.
foreach ($script in Get-ChildItem installer, ansible, scripts -Recurse -Filter *.ps1 -ErrorAction SilentlyContinue) {
    $faults = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref] $null, [ref] $faults)
    foreach ($fault in $faults) { "$($script.Name):$($fault.Extent.StartLineNumber): $($fault.Message)" }
    if ($faults) { $failed += "the syntax of $($script.Name)" }
}
function Step([string] $Name, [string] $Arguments) {
    $step = Start-Process cargo -ArgumentList $Arguments -NoNewWindow -PassThru
    if (-not $step) {
        $script:failed += "$Name (cargo did not start)"
        return
    }
    # PowerShell 5.1 reports no ExitCode unless the handle was read while the process ran.
    $null = $step.Handle
    while (-not $step.WaitForExit(1000)) {
        if ($sshd -and $sshd.HasExited) {
            taskkill /T /F /PID $step.Id
            exit 1
        }
    }
    if ($step.ExitCode) { $script:failed += $Name }
}
Step 'clippy' 'clippy --locked --workspace --lib --bins --features jemalloc,mimalloc -- -D warnings'
Step 'clippy --tests' 'clippy --locked --workspace --tests --features jemalloc,mimalloc -- -D warnings -A clippy::unwrap_used -A clippy::expect_used -A clippy::panic'
Step 'nextest' 'nextest run --locked --workspace --features jemalloc,mimalloc,bench-internals'

if ($failed) {
    "FAILED on ${env:COMPUTERNAME}: $($failed -join ', ')"
    exit 1
}
"ok on ${env:COMPUTERNAME}: syntax of the scripts, clippy, clippy --tests, nextest ($src)"
