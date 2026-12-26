# Project:   hyperi-agent
# File:      installer/test-watch.ps1
# Purpose:   Ends an MSI test that hangs, and keeps a list of what was running
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

# Usage: test-watch.ps1 -Minutes <limit>, in a step before the test's own.
# A hung test outlasts every limit GitHub has, and then GitHub keeps no log of the job.

param([Parameter(Mandatory)] [int] $Minutes)
# The watcher's own start is before that of any later step's shell.
$began = (Get-Process -Id $PID).StartTime
Start-Sleep -Seconds ($Minutes * 60)

# A self-hosted runner can have other work on it, and the log is uploaded.
$isOurs = $env:RUNNER_ENVIRONMENT -eq 'github-hosted'
$processes = Get-CimInstance Win32_Process | Sort-Object CreationDate
& {
    "The MSI test still ran after $Minutes minutes. The newest installer logs:"
    Get-ChildItem *.log | Sort-Object LastWriteTime | Select-Object -Last 3 | ForEach-Object { "$($_.LastWriteTime.ToString('HH:mm:ss')) $($_.Name)" }
    'Every process, oldest first (started, pid, parent, name, and the command line where the host is this job alone):'
    $processes | ForEach-Object { "$($_.CreationDate.ToString('HH:mm:ss')) $($_.ProcessId) $($_.ParentProcessId) $($_.Name) $(if ($isOurs) { $_.CommandLine })" }
} | Out-File -Encoding utf8 test-watch.log

if (-not $isOurs) { exit }
# Ending the runner's own processes would lose the log too, and ending this one's console host would end it.
$processes | Where-Object { $_.CreationDate -gt $began -and $PID -notin $_.ProcessId, $_.ParentProcessId -and $_.Name -notlike 'Runner.*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
