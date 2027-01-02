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

A record is JSON or plain text. It runs on a host's own Python, 3.9 or later.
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
# What auditd wrote, less the time and listener's name a receiver can put in front.
WRITTEN = re.compile(r"type=\S+ msg=audit\(.*")
EVENT_ID = re.compile(r"(?i)(?<![a-z_])event_?id[^\n]*=(\d+)(?:\n|$)")
# The event a numbered line is on Windows. The start of the program that made it has the text too.
LINE_ID = "900"
# An argument of a program, as the start of the one that wrote a line has its text too.
ARGUMENT = re.compile(
    r"(?:^|=)(?:args|a\d+)=|\b(?:EXECVE\b|audit\().*\ba\d+(?:\[\d+\])?="
)
MARKER = re.compile(r"[a-z][a-z0-9]{5,14}")
MOST_LINES = 99_999

Case = Mapping[str, Any]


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
                f'/SO HyperI-WEF-Test /D "{text}"'
            )
        else:
            yield f"logger -p user.warning -t hyperi-arrival '{text}'"
    for on in picked.values():
        if "undo" in on:
            yield on["undo"].replace("{marker}", marker)


def alone(marker: str) -> str:
    """Return a pattern for the marker that another run's longer one doesn't match."""
    return rf"(?<![a-z0-9]){marker}(?![a-z0-9])"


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
    ours = re.compile(alone(marker))
    return [group for group in groups.values() if any(map(ours.search, group))]


def logged(whole: str) -> str:
    """Return the lines of an event that aren't the arguments of a program."""
    return "\n".join(one for one in whole.splitlines() if not ARGUMENT.search(one))


def shows(event: Sequence[str], on: Case, marker: str) -> bool:
    """Return True when an event is the one a case makes."""
    whole = "\n".join(event)
    if on.get("logged"):
        whole = logged(whole)
    if "log" in on:
        has_id = set(map(str, on["ids"])) & set(EVENT_ID.findall(whole))
        in_log = re.search(rf"(?m)(?:^|=){re.escape(on['log'])}$", whole)
        if not in_log or not has_id:
            return False
    wanted = (one.replace("{marker}", alone(marker)) for one in on["has"])
    return all(re.search(one, whole) for one in wanted)


def repeats(found: Iterable[Sequence[str]], came: Mapping[int, int]) -> list[str]:
    """Return which numbered lines and audit records arrived more than once."""
    wrong = []
    again = [number for number, count in came.items() if count > 1]
    if again:
        wrong.append(f"{len(again)} lines arrived more than once, one is {min(again)}")
    copies: Counter[str] = Counter()
    for event in found:
        for one in filter(AUDIT.search, event):
            written = WRITTEN.search(one)
            copies[written[0] if written else one] += 1
    twice = sum(count > 1 for count in copies.values())
    if twice:
        wrong.append(f"{twice} audit records arrived more than once")
    return wrong


def faults(
    text: str,
    picked: Mapping[str, Case],
    marker: str,
    *,
    lines: int,
    first: int = 1,
    outage: bool,
) -> list[str]:
    """Return what is missing, and what came again with no outage to excuse it.

    A numbered line before `first` may be lost.
    """
    found = events(records(text), marker)
    wrong = [
        f"{name}: did not arrive"
        for name, on in picked.items()
        if not any(shows(event, on, marker) for event in found)
    ]
    # A record can hold the line twice, as its message and as the original text.
    came: Counter[int] = Counter()
    is_windows = any("log" in on for on in picked.values())
    for event in found:
        whole = "\n".join(event)
        if is_windows and LINE_ID not in EVENT_ID.findall(whole):
            continue
        numbers = re.findall(rf"{alone(marker)} line (\d{{5}}) end", logged(whole))
        came.update({int(number) for number in numbers})
    asked = range(first, lines + 1)
    if lost := [number for number in asked if number not in came]:
        wrong.append(
            f"{len(lost)} of {len(asked)} lines did not arrive, the first is {lost[0]}"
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
    parser.add_argument(
        "--first", type=int, default=1, help="the first line that has to arrive"
    )
    parser.add_argument("--outage", action="store_true", help="a record may come twice")
    parser.add_argument("--cases", type=Path, default=CASES)
    parser.add_argument("arrived", nargs="?", type=Path)
    # Before Python 3.12, parse_args takes no file name after the options.
    args = parser.parse_intermixed_args()
    if not MARKER.fullmatch(args.marker):
        parser.error("--marker takes a letter, then 5 to 14 letters and digits")
    if not 0 <= args.lines <= MOST_LINES:
        parser.error(f"--lines takes 0 to {MOST_LINES}")
    if not 1 <= args.first <= max(args.lines, 1):
        parser.error("--first takes one of the numbered lines")
    if args.what == "plan" and args.os == "macos" and args.lines:
        parser.error("no level on a Mac reads what logger writes: make your own lines")
    picked = cases(args.cases, args.os, args.level, args.have)
    if args.what == "plan":
        print("\n".join(commands(picked, args.marker, args.os, args.lines)))
        return 0
    if not args.arrived:
        parser.error("check needs the file of what arrived")
    if not picked and not args.lines:
        parser.error("nothing to check: give --lines, or --have integration on a Mac")
    text = args.arrived.read_text(encoding="utf-8", errors="replace")
    wrong = faults(
        text,
        picked,
        args.marker,
        lines=args.lines,
        first=args.first,
        outage=args.outage,
    )
    for one in wrong:
        print(one, file=sys.stderr)
    if not wrong:
        lines = args.lines - args.first + 1 if args.lines else 0
        print(f"{len(picked)} events and {lines} lines arrived")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
