# /// script
# requires-python = ">=3.15"
# dependencies = []
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/performance.py
# Purpose:   Writes the bench counts in docs/performance.md and its chart's data
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/performance.py [--check]
# --check writes nothing and exits 1 when a count differs from the newest run's.
# After a change to the chart's data, draw it again as docs/performance.md says.
"""Write the bench counts of the newest run in docs/performance.tsv into the docs."""

import argparse
import csv
import re
import sys
from collections.abc import Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs/performance.md"
ROWS = ROOT / "docs/performance.tsv"
CHART = ROOT / "docs/charts/what-a-line-costs.tsv"
HOST_CHART = ROOT / "docs/charts/what-a-host-pays.tsv"
WORKLOAD = re.compile(r"(W\d+) is ")
ARM = re.compile(r"\| `(\w+)` \| ([^|]+) \| [^|]+ \| [^|]+ \|")

type Arm = tuple[str, str]

# Each step in the chart: its label, whether it runs as shipped, and its arm.
STEPS: tuple[tuple[str, str, Arm], ...] = (
    ("Read it from the file", "yes", ("W1", "read_b64")),
    ("Mask secrets and personal data", "yes", ("W2", "default_b64")),
    ("Encode it for HTTP", "yes", ("W4", "http_b64")),
    ("Drop debug lines", "no", ("W3", "drop_b64")),
    ("Mask each request id", "no", ("W3", "mask_b64")),
)


def counts(rows: Path) -> dict[Arm, tuple[float, float]]:
    """Return each arm's instructions a line and noise in the newest run.

    Raises:
        ValueError: The run has two rows for one arm.
    """
    with rows.open(encoding="utf-8", newline="") as file:
        runs = list(csv.DictReader(file, delimiter="\t"))
    newest = max(row["run_id"] for row in runs)
    cells: dict[Arm, tuple[float, float]] = {}
    for row in runs:
        kind = (row["run_id"], row["metric"], row["row_kind"])
        if kind == (newest, "instructions", "whole"):
            arm = (row["workload"], row["arm"])
            if arm in cells:
                raise ValueError(f"two rows for {'/'.join(arm)} in the newest run")
            a_line = float(row["median"]) / int(row["b"])
            cells[arm] = (a_line, float(row["noise_floor"]))
    return cells


def filled(page: str, cells: Mapping[Arm, tuple[float, float]]) -> str:
    """Return the page with each arm's cells filled in.

    Args:
        page: The page's text.
        cells: Each arm's instructions a line and noise.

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
            a_line, noise = cells.get(arm, (0, 0))
            lines.append(f"| `{row[1]}` | {row[2]} | {a_line:,.0f} | {noise:.2f} |")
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


def chart(cells: Mapping[Arm, tuple[float, float]]) -> str:
    """Return the chart's data: each step's instructions a line."""
    lines = ["# source: scripts/performance.py", "subject\tshipped\tvalue"]
    for label, shipped, arm in STEPS:
        lines.append(f"{label}\t{shipped}\t{cells[arm][0]:.0f}")
    return "\n".join(lines) + "\n"


def undrawn(chart: Path) -> list[str]:
    """Return a chart's drawings that lack a label or a value of its data."""
    rows = chart.read_text(encoding="utf-8").splitlines()[2:]
    parts = [line.split("\t") for line in rows]
    wanted = {label for label, _, _ in parts}
    wanted |= {f"{int(v):,}" if v.isdecimal() else v for _, _, v in parts}
    drawings = [
        chart.with_name(f"{chart.stem}-{look}.svg") for look in ("light", "dark")
    ]
    texts = {path.name: path.read_text(encoding="utf-8") for path in drawings}
    return [
        name
        for name, text in texts.items()
        if any(f">{w}<" not in text for w in wanted)
    ]


def main() -> int:
    """Write or check the page and return the exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on a difference")
    args = parser.parse_args()
    page = PAGE.read_text(encoding="utf-8")
    try:
        cells = counts(ROWS)
        written = {PAGE: filled(page, cells), CHART: chart(cells)}
    except ValueError as error:
        print(f"{PAGE.relative_to(ROOT)}: {error}", file=sys.stderr)
        return 1
    if not args.check:
        for path, text in written.items():
            path.write_text(text, encoding="utf-8", newline="\n")
        return 0
    for path, text in written.items():
        if path.read_text(encoding="utf-8") != text:
            name = path.relative_to(ROOT)
            print(f"{name} is out of date: run scripts/performance.py", file=sys.stderr)
            return 1
    if old := [*undrawn(CHART), *undrawn(HOST_CHART)]:
        print(f"{', '.join(old)}: draw the chart again", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
