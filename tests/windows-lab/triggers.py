#!/usr/bin/env python3
# Project:   hyperi-agent
# File:      tests/windows-lab/triggers.py
# Purpose:   Writes the script that sets off each Windows rule and looks for it in the Event Log
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write a PowerShell script of the rows in tests/triggers/windows.json, for a throwaway Windows.

    triggers.py [FAMILY...] > fire.ps1

It runs each row, or the rows of the families named, then asks the Event Log for what the row's
rules select since the row began. It needs Windows on C: and an administrator. It clears logs and
changes accounts, policies and the audit policy, so NEVER run it on a host anybody works on.
"""

import json
import secrets
import subprocess
import sys
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

ROOT = Path(__file__).resolve().parents[2]

# A program left waiting on its input would hold the run, so each one's is closed.
HEAD = """\
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$failed = 0
function Invoke-One([string]$Program, [string]$Line) {
    $info = New-Object Diagnostics.ProcessStartInfo $Program, $Line
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $info.RedirectStandardOutput = $info.RedirectStandardError = $true
    $one = [Diagnostics.Process]::Start($info)
    $one.StandardInput.Close()
    $null = $one.StandardOutput.ReadToEndAsync()
    $wrong = $one.StandardError.ReadToEndAsync()
    if (-not $one.WaitForExit(240000)) { $one.Kill(); Write-Host "  stopped after 4 minutes"; return }
    # A program it started can hold its output open.
    $said = if ($wrong.Wait(1000)) { $wrong.Result.Trim() }
    if ($one.ExitCode -or $said) { Write-Host "  exit $($one.ExitCode): $Program $said" }
}
function Test-Role([string]$Role) {
    # Tamper protection, on by default on Windows 11, lets nobody turn Defender off.
    if ($Role -eq 'defender-unlocked') { return -not (Get-MpComputerStatus).IsTamperProtected }
    # GitHub's image turns crash reports off, and this is the value that says so.
    if ($Role -eq 'crash-reports') {
        $wer = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting'
        return (Get-ItemProperty $wer).ForceQueue -ne 1
    }
    $service = @{ defender = 'WinDefend'; sshd = 'sshd'; winrm = 'WinRM' }[$Role]
    if (-not $service) { throw "No test for the role $Role" }
    return [bool](Get-Service $service -ErrorAction SilentlyContinue | Where-Object Status -eq Running)
}
function Find-Rule([string]$Rule, [string[]]$Queries, [string[]]$Shows) {
    $last = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Seconds 1
        foreach ($query in $Queries) {
            $events = Get-WinEvent -FilterXml $query -MaxEvents 1000 -ErrorAction SilentlyContinue
            foreach ($event in $events | Where-Object TimeCreated -ge $script:at) {
                $text = [Net.WebUtility]::HtmlDecode($event.ToXml())
                $missing = $Shows | Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -lt 0 }
                if (-not $missing) { Write-Host "ok $Rule"; return }
            }
        }
    } until ((Get-Date) -gt $last)
    Write-Host "MISSED $Rule"
    $script:failed = 1
}
$undo = {}"""


def load(name: str) -> Any:
    """Return a JSON file of the repo."""
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def text(value: str) -> str:
    """Return `value` as a PowerShell string that expands nothing."""
    return "'" + value.replace("'", "''") + "'"


def texts(values: Sequence[str]) -> str:
    """Return a PowerShell list of strings."""
    return f"@({', '.join(text(value) for value in values)})"


def queries(rule: Mapping[str, Any]) -> list[str]:
    """Return an event query for each log a rule reads, as a log that isn't there fails a whole one."""
    found = []
    for select in rule["select"]:
        path = quoteattr(select["channel"])
        less = [
            f"<Suppress Path={path}>{escape(one['xpath'])}</Suppress>"
            for one in rule.get("suppress", [])
            if one["channel"] == select["channel"]
        ]
        body = f"<Select Path={path}>{escape(select['xpath'])}</Select>{''.join(less)}"
        found.append(f'<QueryList><Query Id="0">{body}</Query></QueryList>')
    return found


def lines(commands: Sequence[Sequence[str]], marker: str) -> list[str]:
    """Return a line of the script for each command."""
    words = [[word.replace("{marker}", marker) for word in each] for each in commands]
    return [
        f"Invoke-One {text(each[0])} {text(subprocess.list2cmdline(each[1:]))}"
        for each in words
    ]


def row_lines(
    row: Mapping[str, Any], rules: Mapping[str, Mapping[str, Any]], marker: str
) -> Iterator[str]:
    """Yield the lines that run one row and look for its rules."""
    roles = row.get("needs", {}).get("roles", [])
    if roles:
        tests = " -and ".join(f"(Test-Role {text(role)})" for role in roles)
        yield f"if (-not ({tests})) {{ Write-Host {text('skipped ' + row['family'])} }} else {{"
    yield f"$undo = {{ {'; '.join(lines(row.get('undo', []), marker))} }}"
    yield "Start-Sleep -Milliseconds 1100; $at = Get-Date"
    yield from lines(row["do"], marker)
    shows = [each.replace("{marker}", marker) for each in row.get("shows", [])]
    for name in row["expect"]:
        found = texts(queries(rules[name]))
        yield f"Find-Rule {text(name)} {found} {texts(shows)}"
    yield "& $undo; $undo = {}"
    if roles:
        yield "}"


def script(
    triggers: Mapping[str, Any], rules: Mapping[str, Mapping[str, Any]], marker: str
) -> Iterator[str]:
    """Yield the script's lines.

    Args:
        triggers: What tests/triggers/windows.json holds.
        rules: Each rule by its id.
        marker: The run's own text, which is the name of what it makes.
    """
    yield HEAD
    yield "try {"
    yield from lines(triggers.get("setup", []), marker)
    for row in triggers["rows"]:
        yield from row_lines(row, rules, marker)
    yield "} finally {"
    yield "& $undo"
    yield from lines(triggers.get("cleanup", []), marker)
    yield "}"
    yield "exit $failed"


def main() -> None:
    """Print the script."""
    triggers = load("tests/triggers/windows.json")
    wanted = set(sys.argv[1:])
    if unknown := wanted - {row["family"] for row in triggers["rows"]}:
        sys.exit(f"No row for {', '.join(sorted(unknown))}")
    if wanted:
        triggers["rows"] = [row for row in triggers["rows"] if row["family"] in wanted]
    rules = {rule["id"]: rule for rule in load("rules/collect/windows.json")["rules"]}
    print(*script(triggers, rules, f"hp{secrets.token_hex(4)}"), sep="\n")


if __name__ == "__main__":
    main()
