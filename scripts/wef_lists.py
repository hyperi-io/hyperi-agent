# /// script
# requires-python = ">=3.15"
# dependencies = []
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/wef_lists.py
# Purpose:   Writes the query lists the Windows agent installs from rules/collect/windows.json
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/wef_lists.py [--check]
# --check writes nothing and exits 1 when a list differs from the rules.
"""Write the agent's Event Log query lists from rules/collect/windows.json.

The lists hold collection alone. The agent adds the noise drops as it starts, so it can take them
out again.
"""

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "collect" / "windows.json"
ASSETS = ROOT / "crates" / "agent-windows" / "assets"
# WinRM rejects a subscription whose query has a comment in front of the QueryList.
HEADER = "  <!-- Written from rules/collect/windows.json by scripts/wef_lists.py. Don't edit it here. -->"
LEVELS = ("low", "medium", "high")
SERVICES = ROOT / "rules" / "profiles" / "services.json"

type Rule = Mapping[str, Any]


def query(rule: Rule) -> list[str]:
    """Return a rule's Query element, a line each."""
    path = quoteattr(rule["select"][0]["channel"])
    lines = [f'  <Query Id="{rule["query_id"]}" Path={path}>']
    lines.append(f"    <!-- {rule['id']}: {rule['why']} -->")
    for tag, key in (("Select", "select"), ("Suppress", "suppress")):
        for part in rule.get(key, ()):
            channel = quoteattr(part["channel"])
            lines.append(f"    <{tag} Path={channel}>{escape(part['xpath'])}</{tag}>")
    lines.append("  </Query>")
    return lines


def taken(rule: Rule) -> tuple[Any, Any]:
    """Return which events a rule reads."""
    return rule["select"], [
        (one["channel"], one["xpath"]) for one in rule.get("suppress", ())
    ]


def picked(rules: Sequence[Rule], services: Sequence[Rule]) -> dict[str, list[Rule]]:
    """Return the rules of each list: one a level, and one a service or overlay that adds to it."""
    found = {}
    for at, level in enumerate(LEVELS):
        held = [r for r in rules if set(LEVELS[: at + 1]) & set(r["collect"])]
        found[level] = [r for r in held if "without" not in r]
        has = [taken(r) for r in found[level]]
        # A stand-in for Sysmon can be a query the level has with it.
        spare = [r for r in held if "without" in r and taken(r) not in has]
        found[f"no-sysmon-{level}"] = spare
    # An overlay that stands for no service has a list of its own.
    alone = {name for rule in rules for name in rule["collect"]} - set(LEVELS)
    for service in services:
        mine = {service["id"], *service["overlays"]}
        if "windows" in service["on"]:
            found[service["id"]] = [r for r in rules if mine & set(r["collect"])]
            alone -= mine
    for name in sorted(alone):
        found[name] = [r for r in rules if name in r["collect"]]
    return {name: held for name, held in found.items() if held}


def lists(rules: Sequence[Rule], services: Sequence[Rule]) -> dict[str, str]:
    """Return each list's text by its file name."""
    out = {}
    for name, held in picked(rules, services).items():
        queries = [query(rule) for rule in held]
        body = [line for lines in queries for line in lines]
        out[f"hyperi-wef-{name}.xml"] = "\n".join(
            ["<QueryList>", HEADER, *body, "</QueryList>", ""]
        )
    return out


def main() -> int:
    """Write the lists, or with --check say which differ."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rules = json.loads(RULES.read_text(encoding="utf-8"))["rules"]
    services = json.loads(SERVICES.read_text(encoding="utf-8"))["services"]
    made = lists(rules, services)
    extra = sorted({path.name for path in ASSETS.glob("hyperi-wef-*.xml")} - set(made))
    for name in extra:
        print(f"{name}: no rule makes this list, so delete it")
    stale = []
    for name, text in made.items():
        path = ASSETS / name
        if path.exists() and path.read_text(encoding="utf-8") == text:
            continue
        stale.append(name)
        if not args.check:
            path.write_text(text, encoding="utf-8", newline="\n")
    verb = "differs from the rules" if args.check else "written"
    for name in stale:
        print(f"{name}: {verb}")
    return 1 if extra or args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
