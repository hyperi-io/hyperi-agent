# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/coverage_page.py
# Purpose:   Checks what the agent says it shows of the shared goals, and writes the page of it
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/coverage_page.py [--check]
# --check writes nothing and exits 1 when the page differs from the files.
"""Check docs/data/coverage.json against the profiles and the event rules.

Each goal says which profiles show it. Every one of them has to read a source named for it.
"""

import argparse
import re
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

import profiles

import rules

DATA = "docs/data/coverage.json"
PAGE = "docs/reference/coverage.md"
# What is read that no rule in rules/collect/ names: its words on the page, and where it's read.
OTHER = {
    "linux": {
        "auth": ("auth log", "low"),
        "packages": ("package manager log", "low"),
        "auditd": ("auditd", "low"),
    },
    "windows": {},
    "macos": {
        "endpoint-security": ("Endpoint Security", "low"),
        "file-check": ("file check", "low"),
        "packages": ("install.log (no integration)", "low"),
    },
}
SERVICES = "services"
AGENT = "agent"
SYSMON = "win-sysmon"
# What a rule that is read only without something else is without, in words.
WITHOUT = {"sysmon": "no Sysmon", "audit": "no integration"}
# The one profile whose events the agent can leave to the endpoint integration.
COMPLIANCE = "compliance"
MAX_EVENT_ID = 0xFFFF
SCHEMA = {
    "type": "object",
    "properties": {
        "format": {"const": 1},
        "about": {"type": "string"},
        "goals": {
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "propertyNames": {"enum": [*OTHER]},
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": {
                        "type": "array",
                        "items": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": MAX_EVENT_ID,
                        },
                        "uniqueItems": True,
                    },
                },
            },
        },
    },
    "required": ["format", "goals"],
    "additionalProperties": False,
}
PROVIDER = re.compile(r"Provider\[@Name='([^']+)'")
INTRO = """\
<!-- Written from docs/data/coverage.json and rules/ by scripts/coverage_page.py. Don't edit it here. -->

# What each profile shows

Each row is one thing that happens on a host, the [profiles](../profiles.md) that show it, any one of which is enough, and where the agent reads it. Most of these events are somebody doing their job, so each row has the everyday work that looks the same.

- The agent reads what the host records and sets no audit rules. What a row reads from auditd, Sysmon, Endpoint Security or the file check needs the [endpoint integration](../endpoint-alignment.md) for that OS. On Linux and Windows, rules of your own that record the same also do.
- Windows writes most Security events only once auditing for them is on, and some roles need [auditing of their own](../windows-logs.md). `validate --explain` names the audit settings it finds off on a host. It can't see the audit entry a file or a directory object needs, so those rows say it.
- On a Windows host with no Sysmon, Windows' own program starts (4688) stand in from `medium`. They have a program's arguments only with the policy "Include command line in process creation events" on.
- The ATT&CK ids are the techniques an event is relevant to, not a finding.
- The three endpoint integrations share this list, so a row means the same thing on each.
"""
STANDARDS = """\
## What the standards ask for

The controls that want one of these events. A control asks for more than the event, such as how long to keep it and who reviews it, and that part is yours. The `compliance` profile is for what the STIGs and CIS name and no level has, and the endpoint integrations set it up.
"""

type Sources = Mapping[str, Sequence[int]]
type Goals = Mapping[str, Mapping[str, Sources]]


def collected(files: rules.Files, os: str) -> dict[str, rules.Rule]:
    """Return an OS's collect rules by id."""
    file = files.get(f"rules/collect/{os}.json", {"rules": []})
    return {rule["id"]: rule for rule in file["rules"]}


def read_services(files: rules.Files, os: str, by: str) -> list[str]:
    """Return the services behind a profile whose own logs the agent reads."""
    return [
        row["id"]
        for row in profiles.rows(files, "services")
        if by in (profiles.EVERY, row["id"], *row["overlays"])
        and row["on"].get(os, {}).get("catalogue")
    ]


def shows(files: rules.Files, os: str, source: str, by: str) -> bool:
    """Return whether a source is read on a host that names one profile."""
    if source == SERVICES:
        return bool(read_services(files, os, by))
    if source == AGENT:
        return by == "tls-check"
    if source in OTHER[os]:
        where = {OTHER[os][source][1]}
    else:
        where = set(rules.places(collected(files, os)[source]))
    if "low" in where:
        return True
    if by in rules.LEVELS:
        lighter = rules.LEVELS[: rules.LEVELS.index(by) + 1]
        return bool(where.intersection(lighter))
    # A service has its overlays' rules, and an overlay those of each service it stands for.
    behind = {by}
    for row in profiles.rows(files, "services"):
        if os in row["on"] and by in (row["id"], *row["overlays"]):
            behind |= {row["id"], *row["overlays"]}
    return bool(where & behind)


def heavier(files: rules.Files, os: str, source: str, by: Iterable[str]) -> str | None:
    """Return the level a source starts at when none of a goal's profiles reads it."""
    if any(shows(files, os, source, one) for one in by):
        return None
    return next((one for one in rules.LEVELS if shows(files, os, source, one)), None)


def event_ids(xpath: str) -> list[int]:
    """Return the event ids a Windows query asks for."""
    found = {int(id) for id in rules.ONE_EVENT.findall(xpath)}
    for first, last in rules.SPAN.findall(xpath):
        found.update(range(int(first), min(int(last), MAX_EVENT_ID) + 1))
    return sorted(found)


def rule_ids(rule: rules.Rule) -> set[int]:
    """Return the event ids a collect rule asks for, none where it takes a whole log."""
    if isinstance(rule["select"], str):
        return set()
    return {id for query in rule["select"] for id in event_ids(query.get("xpath", ""))}


def faults(files: rules.Files, shown: Goals) -> Iterator[str]:
    """Yield each goal with no answer for an OS, and each answer that doesn't hold."""
    goals = {row["id"]: row["on"] for row in profiles.rows(files, "goals")}
    for goal in shown.keys() - goals.keys():
        yield f"{goal}: no goal has this id"
    for goal, on in goals.items():
        answers = shown.get(goal, {})
        for os in sorted(on.keys() ^ answers.keys()):
            yield f"{goal}: {os} is in one of goals.json and coverage.json alone"
        for os in sorted(on.keys() & answers.keys()):
            for fault in answer_faults(files, os, on[os]["by"], answers[os]):
                yield f"{goal}: {fault}"


def answer_faults(
    files: rules.Files, os: str, by: Sequence[str], sources: Sources
) -> Iterator[str]:
    """Yield what doesn't hold of one goal's answer for one OS."""
    from_rules = collected(files, os)
    if odd := sources.keys() - {*OTHER[os], SERVICES, AGENT, *from_rules}:
        yield f"{', '.join(sorted(odd))} is nothing the agent reads on {os}"
        return
    for source, ids in sources.items():
        asks = rule_ids(from_rules[source]) if source in from_rules else set()
        if asks and not ids:
            yield f"{source} needs the event ids that show it"
        # A rule that takes all a provider writes says in `why` which events it's for.
        says = (
            from_rules[source]["why"]
            if os == "windows" and source in from_rules
            else ""
        )
        named = asks or {int(id) for id in re.findall(r"\d+", says)}
        if gone := set(ids) - named:
            yield f"{source} doesn't collect {', '.join(map(str, sorted(gone)))}"
        is_read = any(shows(files, os, source, one) for one in by)
        if not is_read and not heavier(files, os, source, by):
            yield f"{source} is read under none of {', '.join(by)}"
    if not sources and list(by) != [COMPLIANCE]:
        yield f"nothing is named for {os}"
    for one in by:
        if sources and not any(shows(files, os, source, one) for source in sources):
            yield f"nothing named for {os} is read under {one}"


def from_queries(
    rule: rules.Rule, ids: Iterable[int], limits: Sequence[str]
) -> Iterator[tuple[tuple[str, str], set[int]]]:
    """Yield each log a rule reads for a goal, with the limits on it, and the event ids."""
    tail = f" ({', '.join(limits)})" if limits else ""
    if isinstance(rule["select"], str):
        yield ("unified log", tail), set()
        return
    for query in rule["select"]:
        xpath = query.get("xpath", "")
        channel = query["channel"].removeprefix("Microsoft-Windows-")
        asks = set(event_ids(xpath))
        if not ids and (provider := PROVIDER.search(xpath)):
            channel = f"{channel}, all of {provider[1]}"
        if not asks or asks.intersection(ids):
            yield (channel, tail), asks.intersection(ids) or set(ids)


def read_from(files: rules.Files, os: str, by: Sequence[str], sources: Sources) -> str:
    """Return where a goal's events are read, in words."""
    if not sources:
        return "Not in the agent"
    from_rules = collected(files, os)
    words: dict[tuple[str, str], set[int]] = {}
    for source, ids in sources.items():
        if source in OTHER[os]:
            words[OTHER[os][source][0], ""] = set()
        elif source == SERVICES:
            named = {id for one in by for id in read_services(files, os, one)}
            words[f"logs of {', '.join(sorted(named))}", ""] = set()
        elif source == AGENT:
            words["the agent's own check", ""] = set()
        elif source == SYSMON:
            words["Sysmon", ""] = set()
        else:
            rule = from_rules[source]
            limits = [WITHOUT[rule["without"]]] if "without" in rule else []
            if level := heavier(files, os, source, by):
                limits.append(f"from `{level}`")
            for where, found in from_queries(rule, ids, limits):
                words.setdefault(where, set()).update(found)
    return "<br>".join(
        f"{channel} {', '.join(map(str, sorted(ids)))}".strip() + tail
        for (channel, tail), ids in words.items()
    )


def row_of(*cells: str) -> str:
    """Return a table's row, with a cell's own pipes escaped."""
    return f"| {' | '.join(cell.replace('|', '&#124;') for cell in cells)} |"


def table(files: rules.Files, shown: Goals, os: str) -> Iterator[str]:
    """Yield one OS's part of the page."""
    goals = [row for row in profiles.rows(files, "goals") if os in row["on"]]
    yield from (
        f"## {profiles.OSES[os]}",
        "",
        "<details>",
        f"<summary>The {len(goals)} things a {profiles.OSES[os]} host can show</summary>",
        "",
        "| What happens | Profile | Read from | Everyday cause | ATT&CK | Limits |",
        "|---|---|---|---|---|---|",
    )
    for goal in goals:
        on = goal["on"][os]
        by = ", ".join(
            "each service" if name == profiles.EVERY else f"`{name}`"
            for name in on["by"]
        )
        where = read_from(files, os, on["by"], shown[goal["id"]][os])
        attack = ", ".join(on.get("attack", goal.get("attack", []))) or "-"
        note = on.get("note", "").removesuffix(".") or "-"
        yield row_of(goal["what"], by, where, goal["normal"], attack, note)
    yield from ("", "</details>", "")


def asked(files: rules.Files) -> Iterator[str]:
    """Yield the table of controls and the goals that go some way to each."""
    names = {row["id"]: row["name"] for row in profiles.rows(files, "standards")}
    wanted: dict[tuple[str, str], list[str]] = {}
    for goal in profiles.rows(files, "goals"):
        asks = {*goal.get("asks", ())}
        for on in goal["on"].values():
            asks.update(on.get("asks", ()))
        for ask in asks:
            standard, _, clause = ask.partition(" ")
            wanted.setdefault((standard, clause), []).append(goal["what"])
    yield from ("| Control | Events |", "|---|---|")
    for (standard, clause), events in sorted(wanted.items()):
        yield row_of(f"{names[standard]} {clause}".rstrip(), "<br>".join(events))


def page(files: rules.Files, shown: Goals) -> str:
    """Return the reference page."""
    lines = [INTRO]
    for os in profiles.OSES:
        lines += table(files, shown, os)
    return "\n".join([*lines, STANDARDS, *asked(files), ""])


def main() -> int:
    """Check the answers, and write their page or say it differs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = rules.load(rules.ROOT)
    data: dict[str, Any] = rules.parse((rules.ROOT / DATA).read_text(encoding="utf-8"))
    found = rules.schema_faults(DATA, data, SCHEMA)
    if found := found or list(faults(files, data["goals"])):
        print("\n".join(found), file=sys.stderr)
        return 1
    text = page(files, data["goals"])
    path: Path = rules.ROOT / PAGE
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return 0
    if args.check:
        print(f"{PAGE}: differs from {DATA} and rules/", file=sys.stderr)
        return 1
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"{PAGE}: written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
