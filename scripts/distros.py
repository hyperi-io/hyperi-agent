# /// script
# requires-python = ">=3.15"
# dependencies = ["PyYAML==6.0.5"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/distros.py
# Purpose:   Gives CI the images the Linux packages are tested on, and writes the docs page naming the distros
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/distros.py matrix | docs [--check]
"""Reads installer/linux/distros.yaml, the one list of supported Linux distros."""

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LIST = ROOT / "installer/linux/distros.yaml"
PAGE = ROOT / "docs/supported-distros.md"
RUNNERS = {"x86_64": "linux-x64", "aarch64": "linux-arm64"}

INTRO = """\
# Supported Linux distros

<!-- Written by scripts/distros.py from installer/linux/distros.yaml, never edited here. -->

CI installs, upgrades and removes the packages on each version here, on each release and on each change to how they are made. It uses the container images [distros.yaml](../installer/linux/distros.yaml) names, with one or two of the rebuilds standing for RHEL. The binary is static and the same on every distro, and each has an x86_64 and an arm64 package.

| Distro | Versions |
|---|---|
"""

NOTES = """
A container shares its host's kernel, so these tests cover each distro's service manager and tools and not its kernel.

## Older systemd

The agent runs with fewer of its unit's limits where systemd is too old to know them. The package writes the difference to `/usr/lib/systemd/system/hyperi-agent.service.d/old-systemd.conf`.

- Before systemd 239 (Ubuntu 18.04), the unit denies the system call groups for mounts, modules, clocks, swap and debugging. Later versions allow only the calls a service needs.
- Before systemd 231 (RHEL 7, Amazon Linux 2), the unit limits no system calls.
- Before systemd 235 (RHEL 7, Amazon Linux 2), the capability to read every log is on `/usr/bin/hyperi-agent` itself, so only root and the `hyperi-agent` group can run it. The service can write outside `/usr`, `/boot` and `/etc` wherever its user can.

After an OS upgrade from one of these, run `apt-get install --reinstall hyperi-agent` or `dnf reinstall hyperi-agent`, so the unit gets the limits its new systemd knows. `install.sh` does the same where it installed the tarball.
"""


def matrix(distros: list[dict]) -> list[dict[str, str | bool]]:
    """Return the `include` list of linux-packages.yml's test matrix."""
    found = []
    for distro in distros:
        for version in distro["versions"]:
            rest = {
                "docker": version.get("docker", ""),
                "preview": version.get("preview", False),
            }
            for arch in version.get("arches", ["x86_64"]):
                rest["runner"] = RUNNERS[arch]
                found += [{"image": image, **rest} for image in version["images"]]
    return found


def page(distros: list[dict]) -> str:
    """Return docs/supported-distros.md."""
    rows = []
    for distro in distros:
        versions = ", ".join(
            version["version"] + (" (preview)" if version.get("preview") else "")
            for version in distro["versions"]
        )
        rows.append(f"| {distro['name']} | {versions} |\n")
    return INTRO + "".join(rows) + NOTES


def main() -> int:
    """Run the command asked for and return the exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("matrix", help="print the test matrix as JSON")
    docs = commands.add_parser("docs", help=f"write {PAGE.relative_to(ROOT)}")
    docs.add_argument(
        "--check", action="store_true", help="fail when it is out of date"
    )
    args = parser.parse_args()
    distros = yaml.safe_load(LIST.read_text(encoding="utf-8"))["distros"]
    if args.command == "matrix":
        print(json.dumps(matrix(distros)))
    elif not args.check:
        PAGE.write_text(page(distros), encoding="utf-8", newline="\n")
    elif not PAGE.is_file() or PAGE.read_text(encoding="utf-8") != page(distros):
        name = PAGE.relative_to(ROOT)
        print(f"{name} is out of date: run scripts/distros.py docs", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
