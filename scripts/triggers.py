# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/triggers.py
# Purpose:   Checks that each rule family has a trigger or a reason it has none
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/triggers.py tests/triggers.json [--families FILE] [--proven FILE]
"""Check a repo's tests/triggers.json without a host.

The file has to fit rules/triggers.schema.json and name goals and levels that are in rules/profiles.
FILE has the repo's rule families, one to a line, written by the repo from its own rules. Each needs
a row or a reason under `untested`, and a family in no list fails too. A family that another test
of the repo sets off goes in the --proven list: it may have a row and needs none.
"""

import argparse
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

# A compiled module beside the copies would be a file no pin lists.
sys.dont_write_bytecode = True

import rules  # noqa: E402

SCHEMA = "rules/triggers.schema.json"
GOALS = "rules/profiles/goals.json"


def levels(files: rules.Files) -> set[str] | None:
    """Return every level, overlay and service, or None in a repo without the list."""
    names = ("rules/profiles/labels.json", "rules/profiles/services.json")
    if any(name not in files for name in names):
        return None
    labels, services = (files[name] for name in names)
    found = {row.get("level") or row["overlay"] for row in labels["labels"]}
    return found | {row["id"] for row in services["services"]}


def faults(
    triggers: Any,
    files: rules.Files,
    families: Iterable[str] | None = None,
    proven: Iterable[str] = (),
) -> Iterator[str]:
    """Yield what is wrong with a trigger file."""
    if form := rules.schema_faults("triggers", triggers, files[SCHEMA]):
        yield from form
        return
    goals = {goal["id"] for goal in files[GOALS]["goals"]}
    known = levels(files)
    for row in triggers["rows"]:
        if "goal" in row and row["goal"] not in goals:
            yield f"{row['family']}: no goal is called {row['goal']}"
        for name in row["levels"] if known else ():
            if name not in known:
                yield f"{row['family']}: no level, overlay or service is called {name}"
    tried = {row["family"] for row in triggers["rows"]}
    untested = [row["family"] for row in triggers["untested"]]
    for family in rules.twice(untested):
        yield f"{family}: twice under untested"
    for family in sorted(tried.intersection(untested)):
        yield f"{family}: has a row and is under untested"
    if families is None:
        return
    elsewhere, named = set(proven), tried.union(untested)
    ruled = set(families)
    wanted = ruled - elsewhere
    for family in sorted(wanted - named):
        yield f"{family}: no row, and no reason under untested"
    for family in sorted(elsewhere.intersection(untested)):
        yield f"{family}: proven by another test and under untested"
    for family in sorted(named.union(elsewhere) - ruled):
        yield f"{family}: no rule has this family"


def names(path: Path) -> list[str]:
    """Return the names in a file, one to a line, or in stdin for -."""
    stdin = path == Path("-")
    text = sys.stdin.read() if stdin else path.read_text(encoding="utf-8")
    return [line.strip() for line in text.splitlines() if line.strip()]


def main() -> int:
    """Check one trigger file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("triggers", type=Path, help="the repo's tests/triggers.json")
    parser.add_argument(
        "--families", type=Path, metavar="FILE", help="a family to a line, - for stdin"
    )
    parser.add_argument(
        "--proven", type=Path, metavar="FILE", help="those another test sets off"
    )
    args = parser.parse_args()
    if args.proven and not args.families:
        parser.error("--proven needs --families")
    if args.proven and args.proven == args.families:
        parser.error("--proven and --families name one file")
    families = names(args.families) if args.families else None
    proven = names(args.proven) if args.proven else []
    if families == []:
        parser.error(f"{args.families} names no family")
    triggers = rules.parse(args.triggers.read_text(encoding="utf-8"))
    found = [*faults(triggers, rules.load(rules.ROOT), families, proven)]
    print(*found, sep="\n", end="\n" if found else "")
    if not found:
        rows, left = len(triggers["rows"]), len(triggers["untested"])
        print(f"{rows} rows, {left} families untested with a reason")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
