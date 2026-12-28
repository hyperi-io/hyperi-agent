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
HEADER = "<!-- Written from rules/collect/windows.json by scripts/wef_lists.py. Don't edit it here. -->"
LEVELS = ("low", "medium", "high")
ROLES = ("dc", "webserver", "sql")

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


def lists(rules: Sequence[Rule]) -> dict[str, str]:
    """Return each list's text by its file name."""
    picked = {
        f"hyperi-wef-{level}.xml": LEVELS[: at + 1] for at, level in enumerate(LEVELS)
    }
    picked |= {f"hyperi-wef-overlay-{role}.xml": (role,) for role in ROLES}
    out = {}
    for name, collect in picked.items():
        queries = [query(rule) for rule in rules if rule["collect"] in collect]
        body = [line for lines in queries for line in lines]
        out[name] = "\n".join([HEADER, "<QueryList>", *body, "</QueryList>", ""])
    return out


def main() -> int:
    """Write the lists, or with --check say which differ."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rules = json.loads(RULES.read_text(encoding="utf-8"))["rules"]
    stale = []
    for name, text in lists(rules).items():
        path = ASSETS / name
        if path.exists() and path.read_text(encoding="utf-8") == text:
            continue
        stale.append(name)
        if not args.check:
            path.write_text(text, encoding="utf-8", newline="\n")
    verb = "differs from the rules" if args.check else "written"
    for name in stale:
        print(f"{name}: {verb}")
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
