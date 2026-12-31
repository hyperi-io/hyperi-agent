#!/usr/bin/env python3
# Project:   hyperi-agent
# File:      tests/arrival/arrived.py
# Purpose:   Makes the events of the arrival test on a host, and checks each one reached a receiver
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
"""Make the events in cases.json with a marker in each, or check that they arrived.

plan   prints the commands for one OS, to run on a throwaway host.
check  reads what a receiver took, one record a line, and names each event that is
       missing or came more often than it should. With --lines N it also looks for
       the numbered lines that plan prints.

A record is JSON or plain text. Only the Python standard library is needed.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

CASES = Path(__file__).with_name("cases.json")
LEVELS = ("low", "medium", "high")
# auditd writes one event as several lines, which share its time and number.
AUDIT = re.compile(r"audit\((\d+\.\d+:\d+)\)")
MARKER = re.compile(r"[a-z][a-z0-9]{5,14}")

type Case = Mapping[str, Any]


def cases(path: Path, os: str, level: str, have: Iterable[str]) -> dict[str, Case]:
    """Return the cases of one OS that a host at a level should show."""
    file = json.loads(path.read_text(encoding="utf-8"))
    reached = LEVELS[: LEVELS.index(level) + 1]
    met = {"", *have}
    picked = {}
    for case in file["cases"]:
        on = case["os"].get(os)
        if on and on["by"] in reached and on.get("needs", "") in met:
            picked[case["id"]] = on
    return picked


def numbered(marker: str, number: int) -> str:
    """Return the text of one numbered line, which shows what an outage lost."""
    return f"{marker} line {number:05d} end"


def commands(
    picked: Mapping[str, Case], marker: str, os: str, lines: int
) -> Iterator[str]:
    """Yield the commands that make the events, then those that tidy up."""
    for on in picked.values():
        yield on["do"].replace("{marker}", marker)
    for number in range(1, lines + 1):
        text = numbered(marker, number)
        if os == "windows":
            yield (
                "eventcreate.exe /L APPLICATION /T ERROR /ID 900 "
                f'/SO HyperI-Arrival /D "{text}"'
            )
        else:
            yield f"logger -p user.warning -t hyperi-arrival '{text}'"
    for on in picked.values():
        if "undo" in on:
            yield on["undo"].replace("{marker}", marker)


def strings(value: object) -> Iterator[str]:
    """Yield every value in a record as text, a field's with its name in front."""
    if isinstance(value, Mapping):
        for key, inner in value.items():
            yield from (f"{key}={one}" for one in strings(inner))
    elif isinstance(value, list):
        for inner in value:
            yield from strings(inner)
    elif value is not None:
        yield str(value)


def records(text: str) -> list[str]:
    """Return each record's text, a JSON one as its fields."""
    found = []
    for line in filter(str.strip, text.splitlines()):
        try:
            value = json.loads(line)
        except ValueError:
            value = line
        found.append("\n".join(strings(value)))
    return found


def events(all_records: Iterable[str], marker: str) -> list[list[str]]:
    """Return the records of each event with the marker, one audit event's together."""
    groups: dict[str, list[str]] = defaultdict(list)
    for place, record in enumerate(all_records):
        audit = AUDIT.search(record)
        groups[audit[1] if audit else f"#{place}"].append(record)
    return [group for group in groups.values() if any(marker in one for one in group)]


def shows(event: Sequence[str], on: Case, marker: str) -> bool:
    """Return True when an event is the one a case makes."""
    whole = "\n".join(event)
    if "log" in on:
        ids = "|".join(map(str, on["ids"]))
        has_id = re.search(rf"(?i)event_?id[^\n]*=({ids})(\n|$)", whole)
        if on["log"] not in whole or not has_id:
            return False
    wanted = (one.replace("{marker}", marker) for one in on["has"])
    return all(re.search(one, whole) for one in wanted)


def repeats(found: Iterable[Sequence[str]], came: Mapping[int, int]) -> list[str]:
    """Return which numbered lines and audit records arrived more than once."""
    wrong = []
    again = [number for number, count in came.items() if count > 1]
    if again:
        wrong.append(f"{len(again)} lines arrived more than once, one is {min(again)}")
    copies: Counter[str] = Counter()
    for event in found:
        copies.update(one for one in event if AUDIT.search(one))
    twice = sum(count > 1 for count in copies.values())
    if twice:
        wrong.append(f"{twice} audit records arrived more than once")
    return wrong


def faults(
    text: str, picked: Mapping[str, Case], marker: str, *, lines: int, outage: bool
) -> list[str]:
    """Return what is missing, and what came again with no outage to excuse it."""
    found = events(records(text), marker)
    wrong = [
        f"{name}: did not arrive"
        for name, on in picked.items()
        if not any(shows(event, on, marker) for event in found)
    ]
    # A record can hold the line twice, as its message and as the original text.
    came: Counter[int] = Counter()
    for event in found:
        numbers = re.findall(rf"{marker} line (\d{{5}}) end", "\n".join(event))
        came.update({int(number) for number in numbers})
    lost = [number for number in range(1, lines + 1) if number not in came]
    if lost:
        wrong.append(
            f"{len(lost)} of {lines} lines did not arrive, the first is {lost[0]}"
        )
    return wrong if outage else wrong + repeats(found, came)


def main() -> int:
    """Print the plan for a host, or what is wrong with what arrived."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("what", choices=("plan", "check"))
    parser.add_argument("--os", required=True, choices=("linux", "windows", "macos"))
    parser.add_argument(
        "--marker", required=True, help="6 to 15 letters and digits, new each run"
    )
    parser.add_argument("--level", default="low", choices=LEVELS)
    parser.add_argument(
        "--have",
        action="append",
        default=[],
        choices=("audit", "integration"),
        help="what the host has for the cases that need it",
    )
    parser.add_argument("--lines", type=int, default=0, help="how many numbered lines")
    parser.add_argument("--outage", action="store_true", help="a record may come twice")
    parser.add_argument("--cases", type=Path, default=CASES)
    parser.add_argument("arrived", nargs="?", type=Path)
    args = parser.parse_args()
    if not MARKER.fullmatch(args.marker):
        parser.error("--marker takes a letter, then 5 to 14 letters and digits")
    picked = cases(args.cases, args.os, args.level, args.have)
    if args.what == "plan":
        print("\n".join(commands(picked, args.marker, args.os, args.lines)))
        return 0
    if not args.arrived:
        parser.error("check needs the file of what arrived")
    text = args.arrived.read_text(encoding="utf-8", errors="replace")
    wrong = faults(text, picked, args.marker, lines=args.lines, outage=args.outage)
    for one in wrong:
        print(one, file=sys.stderr)
    if not wrong:
        print(f"{len(picked)} events and {args.lines} lines arrived")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
