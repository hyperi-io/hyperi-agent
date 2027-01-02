# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/profiles.py
# Purpose:   Checks the shared profiles: levels, overlays, services and goals
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/profiles.py [--check]
# --check writes nothing and exits 1 when the reference page differs from the files.
"""Check the shared profiles in rules/profiles/.

The form is in rules/profiles/schema.json. This holds the files to each other: every name one uses
is in the file that has it, and every technique is one MITRE still has.
"""

import argparse
import re
import sys
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

import wef_lists

import rules

FOLDER = "rules/profiles/"
SCHEMA = f"{FOLDER}schema.json"
KINDS = ("labels", "services", "goals", "standards")
# Stands for each service a host runs.
EVERY = "every-service"
PAGE = "docs/reference/profiles.md"
HEADER = "<!-- Written from rules/profiles/ by scripts/profiles.py. Don't edit it here. -->\n"
READS = (
    "What the agent reads of each. `events` is an Event Log list in the default collection. "
    "`logs` is what its service definition reads: log files, the journal or an Event Log channel. "
    "`container logs` need `discover.containers: true`. "
    "A service with none is a name the endpoint integrations use. "
    "The agent has no service definitions for macOS."
)
FOR_INTEGRATIONS = (
    "The OSes where the agent or an endpoint integration uses the name. "
    "`connections`, `dns-lookups` and `compliance` add nothing to the agent, nor does one whose services all have `-` below. "
    "`developer` adds one Event Log list to it on Windows."
)
PART = re.compile(r"^ +(?:- )?part:", re.MULTILINE)
IN_CONTAINER = re.compile(r"^    fields: (?:cri|docker-json)(?: +#.*)?$", re.MULTILINE)
OSES = {"linux": "Linux", "windows": "Windows", "macos": "macOS"}

type Row = dict[str, Any]


def rows(files: rules.Files, kind: str) -> list[Row]:
    """Return a profiles file's list."""
    return files[f"{FOLDER}{kind}.json"][kind]


def overlays(files: rules.Files) -> dict[str, Row]:
    """Return each overlay by its name."""
    return {row["overlay"]: row for row in rows(files, "labels") if "overlay" in row}


def names(files: rules.Files, os: str | None = None) -> set[str]:
    """Return every level, overlay and service, or those with something for one OS."""
    services = [row for row in rows(files, "services") if os is None or os in row["on"]]
    behind = {name for row in services for name in row["overlays"]}
    kept = {
        name
        for name, row in overlays(files).items()
        if os is None or name in behind or os in row.get("os", ())
    }
    return {*rules.LEVELS, *kept, *(row["id"] for row in services)}


def form_faults(files: rules.Files) -> Iterator[str]:
    """Yield each file missing or too many, and what the others break of the schema."""
    wanted = {SCHEMA, *(f"{FOLDER}{kind}.json" for kind in KINDS)}
    for name in sorted(n for n in files if n.startswith(FOLDER) and n not in wanted):
        yield f"{name}: nothing reads this file"
    if SCHEMA not in files:
        yield f"{SCHEMA}: it isn't there"
        return
    for kind in KINDS:
        name = f"{FOLDER}{kind}.json"
        if name not in files:
            yield f"{name}: it isn't there"
            continue
        # The file's own part of the schema, as `oneOf` says nothing of what is wrong.
        own = {"$ref": f"#/$defs/{kind}File", "$defs": files[SCHEMA]["$defs"]}
        yield from rules.schema_faults(name, files[name], own)


def label_faults(files: rules.Files) -> Iterator[str]:
    """Yield what is wrong with the levels and overlays."""
    labels = rows(files, "labels")
    levels = [row["level"] for row in labels if "level" in row]
    if tuple(levels) != rules.LEVELS:
        yield f"the levels are {', '.join(rules.LEVELS)}, in that order"
    services = rows(files, "services")
    every = [row["overlay"] for row in labels if "overlay" in row]
    every += [*levels, EVERY, *(row["id"] for row in services)]
    for one in rules.twice(every):
        yield f"{one}: two of the levels, overlays and services have this name"
    behind = {name for row in services for name in row["overlays"]}
    for name, row in overlays(files).items():
        if row["kind"] == "service" and name not in behind:
            yield f"{name}: no service is in this overlay"


def service_faults(files: rules.Files) -> Iterator[str]:
    """Yield what is wrong with the services."""
    known = overlays(files)
    for row in rows(files, "services"):
        for name in row["overlays"]:
            if known.get(name, {}).get("kind") != "service":
                yield f"{row['id']}: {name} is not an overlay of services"
        for os, on in row["on"].items():
            yield from path_faults(f"{row['id']} on {os}", on)
            defined = on.get("catalogue", ())
            if defined and row["id"] not in defined:
                yield f"{row['id']} on {os}: no definition in catalogue/ has its id"
            for id in defined:
                if not definition(os, id).is_file():
                    yield f"{row['id']} on {os}: catalogue/ has no {id}"
                elif f"\nid: {id}\n" not in f"\n{text_of(os, id)}":
                    yield f"{row['id']} on {os}: catalogue/{os}/{id}.yaml has another id"


def path_faults(where: str, on: Mapping[str, Any]) -> Iterator[str]:
    """Yield each path a service says something of and doesn't list."""
    kept = ("config", "tools", "programs", "secrets")
    listed = {path for key in kept for path in on.get(key, ())}
    for path in on.get("not_in_a_package", ()):
        if path not in listed:
            yield f"{where}: {path} is under `not_in_a_package` alone"
    for path in on.get("readers", ()):
        if path not in on.get("secrets", ()):
            yield f"{where}: {path} has readers and is no secret"


def asked(goal: Mapping[str, Any]) -> set[str]:
    """Return the controls that want a goal, on any OS."""
    return {
        ask for each in (goal, *goal["on"].values()) for ask in each.get("asks", ())
    }


def goal_faults(files: rules.Files) -> Iterator[str]:
    """Yield each goal that names something no other file has."""
    goals = rows(files, "goals")
    for one in rules.twice(row["id"] for row in goals):
        yield f"{one}: two goals have this id"
    known, everywhere = overlays(files), names(files) | {EVERY}
    here = {os: names(files, os) | {EVERY} for row in goals for os in row["on"]}
    standards = {row["id"] for row in rows(files, "standards")}
    for one in rules.twice(row["id"] for row in rows(files, "standards")):
        yield f"{one}: two standards have this id"
    for row in goals:
        for os, on in row["on"].items():
            for name in on["by"]:
                if name not in everywhere:
                    yield f"{row['id']}: {name} is no level, overlay or service"
                elif name not in here[os]:
                    yield f"{row['id']}: {name} has nothing on {os}"
            if len(set(on["by"]) & set(rules.LEVELS)) > 1:
                yield f"{row['id']}: a level holds those below it, so {os} names one"
            yield from attack_faults(row["id"], on.get("attack", ()), files)
        yield from attack_faults(row["id"], row.get("attack", ()), files)
        for ask in asked(row):
            if ask.partition(" ")[0] not in standards:
                yield f"{row['id']}: {ask} is of no standard in standards.json"
        normal = row.get("normal_on", ())
        for one in rules.twice(one["overlay"] for one in normal):
            yield f"{row['id']}: {one} is twice under `normal_on`"
        for one in normal:
            if one["overlay"] not in known:
                yield f"{row['id']}: {one['overlay']} is no overlay"


def attack_faults(
    goal: str, techniques: Iterable[str], files: rules.Files
) -> Iterator[str]:
    """Yield each technique MITRE has retired or doesn't have."""
    attack = files["attack/attack.json"]
    for one in techniques:
        if one in attack["retired"]:
            yield f"{goal}: {one} is retired, see attack/attack.json"
        elif one not in attack["techniques"]:
            yield f"{goal}: {one} is not in attack/attack.json"


def rule_faults(files: rules.Files) -> Iterator[str]:
    """Yield each event rule that names a profile or a goal no file has for its OS."""
    goals = {row["id"]: row["on"] for row in rows(files, "goals")}
    for path, file in files.items():
        folder, _, os = path.removeprefix("rules/").removesuffix(".json").partition("/")
        if folder not in ("collect", "labels"):
            continue
        known, known_overlays = names(files, os), overlays(files)
        for rule in file["rules"]:
            where = rules.places(rule) if folder == "collect" else ()
            for name in where:
                if name not in known:
                    yield f"{rule['id']}: {name} is no profile with anything on {os}"
                kind = known_overlays.get(name, {}).get("kind", "service")
                if kind not in ("service", "machine"):
                    yield f"{rule['id']}: {name} picks up no event, as it is no kind of machine or service"
            if len(set(where) & set(rules.LEVELS)) > 1:
                yield f"{rule['id']}: a level holds those below it, so it names one"
            if "without" in rule and set(where) - set(rules.LEVELS):
                yield f"{rule['id']}: `without` goes with a level alone"
            for goal in rule.get("goals", ()):
                if os not in goals.get(goal, ()):
                    yield f"{rule['id']}: {goal} is no goal on {os}"


def faults(files: rules.Files) -> list[str]:
    """Return what is wrong with the profiles, and with the event rules' use of them."""
    if form := list(form_faults(files)):
        return form
    return [
        *label_faults(files),
        *service_faults(files),
        *goal_faults(files),
        *rule_faults(files),
    ]


def definition(os: str, id: str) -> Path:
    """Return where a service definition is."""
    return rules.ROOT / f"catalogue/{os}/{id}.yaml"


def text_of(os: str, id: str) -> str:
    """Return a service definition as written."""
    return definition(os, id).read_text(encoding="utf-8")


def reads(os: str, id: str) -> set[str]:
    """Return which of `logs` and `container logs` a service definition reads."""
    text = text_of(os, id)
    inside = len(IN_CONTAINER.findall(text))
    kinds = {"container logs"} if inside else set()
    return kinds if inside and inside == len(PART.findall(text)) else {"logs", *kinds}


def page(files: rules.Files, listed: Iterable[str]) -> str:
    """Return the reference page, given the services with an Event Log list."""
    lines = [
        HEADER,
        "# Profile names",
        "",
        "Every built-in name `profiles` takes. The `id` of a service definition of your own works too. `leave_out` takes all of them but the levels. [Profiles](../profiles.md) says how they add up.",
        "",
        "## Levels",
        "",
        "Each has all of the one before it.",
        "",
        "| Level | For |",
        "|---|---|",
        *(
            f"| `{row['level']}` | {row['for']} |"
            for row in rows(files, "labels")
            if "level" in row
        ),
        "",
        "## Overlays",
        "",
        FOR_INTEGRATIONS,
        "",
        "| Overlay | For | OS |",
        "|---|---|---|",
    ]
    lines += [
        f"| `{name}` | {row['for']} | {', '.join(OSES[os] for os in OSES if name in names(files, os))} |"
        for name, row in overlays(files).items()
    ]
    lines += [
        "",
        "## Services",
        "",
        READS,
        "",
        "<details>",
        "<summary>Every service and what the agent reads of it</summary>",
        "",
        "| Service | Overlays | Linux | Windows |",
        "|---|---|---|---|",
    ]
    listed = set(listed)
    for row in sorted(rows(files, "services"), key=lambda row: row["id"]):
        cells = []
        for os in ("linux", "windows"):
            ids = row["on"].get(os, {}).get("catalogue", [])
            kinds = {"events"} if os == "windows" and row["id"] in listed else set()
            kinds = kinds.union(*(reads(os, id) for id in ids))
            order = ("events", "logs", "container logs")
            cells.append(", ".join(one for one in order if one in kinds) or "-")
        lines.append(
            f"| `{row['id']}` | {', '.join(row['overlays'])} | {' | '.join(cells)} |"
        )
    return "\n".join([*lines, "", "</details>", ""])


def main() -> int:
    """Check the profiles, and write their reference page or say it differs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = rules.load(rules.ROOT)
    found = faults(files)
    for one in found:
        print(one, file=sys.stderr)
    if found:
        return 1
    print(", ".join(f"{len(rows(files, kind))} {kind}" for kind in KINDS))
    windows = files["rules/collect/windows.json"]["rules"]
    text = page(files, wef_lists.picked(windows, rows(files, "services")))
    path = rules.ROOT / PAGE
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return 0
    if args.check:
        print(f"{PAGE}: differs from rules/profiles/", file=sys.stderr)
        return 1
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"{PAGE}: written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
