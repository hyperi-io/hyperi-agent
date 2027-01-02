#!/usr/bin/env python3
# Project:   hyperi-agent
# File:      tests/macos-lab/triggers.py
# Purpose:   Writes the script that sets off each macOS rule on a Mac and looks for it in the log
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Write a shell script of the rows in tests/triggers/macos.json, for root on a throwaway Mac.

    triggers.py > fire.sh

It runs each row, then asks macOS's log for what the row's rules select since the row began. It
needs jq. It makes and deletes an account and changes settings, so NEVER run it on a Mac you work
from.
"""

import json
import secrets
import shlex
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

# The agent reads log messages alone, and `log show` has the start of each activity too.
HEAD = """\
[ "$(id -u)" = 0 ] || { echo "Run it as root" >&2; exit 2; }
command -v jq >/dev/null || { echo "It needs jq" >&2; exit 2; }
now() { date '+%Y-%m-%d %H:%M:%S'; }
failed=0
look() {
    found=$(log show --info --start "$at" --style ndjson --predicate "$2" 2>/dev/null |
        jq -c --argjson shows "$3" 'select(.eventType == "logEvent") |
            (.eventMessage // "" | ascii_downcase) as $text |
            select(all($shows[]; ascii_downcase as $one | $text | contains($one)))' |
        wc -l | tr -d ' ')
    if [ "$found" -gt 0 ]; then echo "ok $1: $found"; else echo "MISSED $1"; failed=1; fi
}
undo() { :; }
trap 'exit 130' INT TERM"""


def load(name: str) -> Any:
    """Return a JSON file of the repo."""
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def lines(
    commands: Sequence[Sequence[str]], marker: str, before: str = ""
) -> list[str]:
    """Return a shell line for each command, whose own output and status say nothing."""
    words = [[word.replace("{marker}", marker) for word in each] for each in commands]
    return [f"{before}{shlex.join(each)} </dev/null >/dev/null 2>&1" for each in words]


def function(name: str, body: Sequence[str]) -> list[str]:
    """Return a shell function's lines."""
    return [f"{name}() {{", *body, "}"]


def script(
    triggers: Mapping[str, Any], rules: Mapping[str, str], marker: str
) -> list[str]:
    """Return the script's lines, for the rows whose family is in `rules`.

    Args:
        triggers: What tests/triggers/macos.json holds.
        rules: The predicate of each rule by its id.
        marker: The run's own text, which is the name of its account too.
    """
    out = [HEAD, "trap finish EXIT"]
    out += function("finish", ["undo", *lines(triggers.get("cleanup", []), marker)])
    for line in lines(triggers.get("setup", []), marker):
        out.append(f"{line} || {{ echo 'The setup failed' >&2; exit 2; }}")
    for row in triggers["rows"]:
        if row["family"] not in rules:
            continue
        before = f"sudo -u {marker} " if row.get("as") == "account" else ""
        out += function("undo", [":", *lines(row.get("undo", []), marker)])
        # The log is asked by the second, so a row starts clear of the one before it.
        out.append("sleep 2; at=$(now); sleep 1")
        out += lines(row["do"], marker, before)
        out.append("sleep 3")
        shows = json.dumps(row.get("shows", [])).replace("{marker}", marker)
        out += [
            shlex.join(["look", name, rules[name], shows]) for name in row["expect"]
        ]
        out += ["undo", "undo() { :; }"]
    return [*out, "exit $failed"]


def main() -> None:
    """Print the script."""
    found = load("rules/collect/macos.json")["rules"]
    rules = {rule["id"]: rule["select"] for rule in found}
    marker = f"hp{secrets.token_hex(4)}"
    print(*script(load("tests/triggers/macos.json"), rules, marker), sep="\n")


if __name__ == "__main__":
    sys.exit(main())
