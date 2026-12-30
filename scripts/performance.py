# /// script
# requires-python = ">=3.15"
# dependencies = []
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/performance.py
# Purpose:   Writes the counts in docs/performance.md from docs/performance.tsv
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/performance.py [--check]
# --check writes nothing and exits 1 when a count differs from the newest run's.
"""Write the counts in docs/performance.md from the newest run in docs/performance.tsv."""

import argparse
import csv
import re
import sys
from collections.abc import Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs/performance.md"
ROWS = ROOT / "docs/performance.tsv"
WORKLOAD = re.compile(r"(W\d+) is ")
ARM = re.compile(r"\| `(\w+)` \| ([^|]+) \| [^|]+ \| [^|]+ \|")

type Arm = tuple[str, str]


def counts(rows: Path) -> dict[Arm, str]:
    """Return the last two cells of each workload's arm in the newest run.

    Raises:
        ValueError: The run has two rows for one arm.
    """
    with rows.open(encoding="utf-8", newline="") as file:
        runs = list(csv.DictReader(file, delimiter="\t"))
    newest = max(row["run_id"] for row in runs)
    cells: dict[Arm, str] = {}
    for row in runs:
        kind = (row["run_id"], row["metric"], row["row_kind"])
        if kind == (newest, "instructions", "whole"):
            arm = (row["workload"], row["arm"])
            if arm in cells:
                raise ValueError(f"two rows for {'/'.join(arm)} in the newest run")
            a_line = float(row["median"]) / int(row["b"])
            noise = float(row["noise_floor"])
            cells[arm] = f"{a_line:,.0f} | {noise:.2f}"
    return cells


def filled(page: str, cells: Mapping[Arm, str]) -> str:
    """Return the page with each arm's cells filled in.

    Args:
        page: The page's text.
        cells: Each arm's last two cells.

    Raises:
        ValueError: The page and the run don't name the same arms, once each, or an
            arm's row isn't four cells.
    """
    lines: list[str] = []
    named: list[Arm] = []
    workload = ""
    for line in page.splitlines():
        if start := WORKLOAD.match(line):
            workload = start[1]
        if row := ARM.fullmatch(line):
            arm = (workload, row[1])
            named.append(arm)
            lines.append(f"| `{row[1]}` | {row[2]} | {cells.get(arm, '')} |")
        elif line.lstrip().startswith("| `"):
            raise ValueError(f"not an arm's four cells: {line}")
        else:
            lines.append(line)
    if odd := [
        arm for arm in {*named, *cells} if named.count(arm) != 1 or arm not in cells
    ]:
        names = ", ".join("/".join(arm) for arm in sorted(odd))
        raise ValueError(f"not once in both the page and the newest run: {names}")
    return "\n".join(lines) + "\n"


def main() -> int:
    """Write or check the page and return the exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on a difference")
    args = parser.parse_args()
    name = PAGE.relative_to(ROOT)
    page = PAGE.read_text(encoding="utf-8")
    try:
        new = filled(page, counts(ROWS))
    except ValueError as error:
        print(f"{name}: {error}", file=sys.stderr)
        return 1
    if not args.check:
        PAGE.write_text(new, encoding="utf-8", newline="\n")
    elif new != page:
        print(f"{name} is out of date: run scripts/performance.py", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
