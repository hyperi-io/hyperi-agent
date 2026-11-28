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
$env:CARGO_TARGET_DIR = Join-Path $Work 'hyperi-agent\target'
$src = Join-Path $Work $Run
$tar = Join-Path $HOME "$Run.tar"
New-Item -ItemType Directory -Force $src | Out-Null
# -m: extraction time as mtime, so the shared target never reuses a newer build of older sources.
tar -xmf $tar -C $src
Remove-Item -LiteralPath $tar, $PSCommandPath -Force
Set-Location $src

$failed = @()
cargo clippy --workspace --lib --bins --features jemalloc -- -D warnings
if ($LASTEXITCODE) { $failed += 'clippy' }
cargo clippy --workspace --tests --features jemalloc -- -D warnings -A clippy::unwrap_used -A clippy::expect_used -A clippy::panic
if ($LASTEXITCODE) { $failed += 'clippy --tests' }
cargo nextest run -p agent-windows
if ($LASTEXITCODE) { $failed += 'nextest agent-windows' }

if ($failed) {
    "FAILED on ${env:COMPUTERNAME}: $($failed -join ', ')"
    exit 1
}
"ok on ${env:COMPUTERNAME}: clippy, clippy --tests, nextest agent-windows ($src)"
