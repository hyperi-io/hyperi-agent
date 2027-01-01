# /// script
# requires-python = ">=3.15"
# dependencies = []
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/release_assets.py
# Purpose:   Gives a release's built installers the versioned names its GitHub release carries
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/release_assets.py <version> <built dir> <out dir> [--notes FILE]
"""Copies a release's files out of the run's own artifacts, and with --notes writes the notes' Downloads table.

The built dir has a folder for each artifact: linux, macos, windows, policy and ansible.
"""

import argparse
import shutil
import sys
import zipfile
from pathlib import Path
from typing import NamedTuple

ARCHES = ("x86_64", "aarch64")
DOWNLOADS_HEADING = "## Downloads"
POLICY_FILES = (
    "admx/hyperi-agent.admx",
    "admx/en-US/hyperi-agent.adml",
    "jamf/io.hyperi.agent.json",
    "jamf/io.hyperi.agent.example.mobileconfig",
)


class Asset(NamedTuple):
    """One file of the GitHub release."""

    built: str
    """Its path in the built dir."""
    name: str
    platform: str | None = None
    """Its row of the Downloads table, or None for a file the table leaves out."""
    text: str = ""


def assets(version: str) -> list[Asset]:
    """Return every file of the release but the policy templates, in the table's order."""
    stem = f"hyperi-agent-{version}"
    debs = [
        Asset(
            f"linux/hyperi-agent_{arch}.deb",
            f"hyperi-agent_{version}_{arch}.deb",
            "Debian, Ubuntu",
            arch,
        )
        for arch in ("amd64", "arm64")
    ]
    rpms, apks, tarballs, sboms = [], [], [], []
    for arch in ARCHES:
        rpm = f"linux/hyperi-agent.{arch}.rpm"
        rpms.append(Asset(rpm, f"{stem}.{arch}.rpm", "RHEL, Fedora, SUSE", arch))
        apk = f"linux/hyperi-agent_{arch}.apk"
        apks.append(Asset(apk, f"{stem}-{arch}.apk", "Alpine", arch))
        tar = f"linux/hyperi-agent-linux-{arch}.tar.gz"
        tar_name = f"{stem}-linux-{arch}.tar.gz"
        tarballs.append(Asset(tar, tar_name, "Any Linux distro", arch))
        sbom = f"linux/hyperi-agent-linux-{arch}.cdx.json"
        sboms.append(Asset(sbom, f"{stem}-linux-{arch}.cdx.json"))
    mac = "hyperi-agent-macos-aarch64"
    mac_name = f"{stem}-macos-aarch64"
    return [
        Asset(f"windows/{stem}.msi", f"{stem}.msi", "Windows", f"{stem}.msi"),
        *debs,
        *rpms,
        *apks,
        *tarballs,
        # macOS ships for Apple silicon only.
        Asset(f"macos/{mac}.tar.gz", f"{mac_name}.tar.gz", "macOS", "Apple silicon"),
        # Every platform's tarball has the same start, so the name says which this is.
        Asset(
            f"ansible/{stem}.tar.gz", f"{stem}-ansible.tar.gz", "Ansible", "collection"
        ),
        *sboms,
        Asset(f"macos/{mac}.cdx.json", f"{mac_name}.cdx.json"),
        Asset(f"windows/{stem}.cdx.json", f"{stem}-windows-x86_64.cdx.json"),
    ]


def templates_name(version: str) -> str:
    """Return the name of the Group Policy and Jamf templates' zip."""
    return f"hyperi-agent-{version}-policy-templates.zip"


def downloads(version: str) -> str:
    """Return the release notes' Downloads table, which GitHub shows above the folded assets."""
    tag = f"https://github.com/hyperi-io/hyperi-agent/releases/download/v{version}"
    rows: dict[str, list[str]] = {}
    for asset in assets(version):
        if asset.platform:
            link = f"[{asset.text}]({tag}/{asset.name})"
            rows.setdefault(asset.platform, []).append(link)
    rows["Group Policy and Jamf"] = [
        f"[policy templates]({tag}/{templates_name(version)})"
    ]
    lines = [f"| {platform} | {', '.join(links)} |" for platform, links in rows.items()]
    guide = "https://github.com/hyperi-io/hyperi-agent/blob/main/docs/install.md"
    return (
        f"{DOWNLOADS_HEADING}\n\n| Platform | File |\n|---|---|\n"
        + "\n".join(lines)
        + f"\n\nFleets install from the package repos, Intune, Group Policy or an MDM: [install]({guide}).\n"
    )


def collect(version: str, built: Path, out: Path) -> None:
    """Copy every file of the release into out, failing on one that isn't in built."""
    out.mkdir(parents=True, exist_ok=True)
    for asset in assets(version):
        shutil.copyfile(built / asset.built, out / asset.name)
    with zipfile.ZipFile(
        out / templates_name(version), "w", zipfile.ZIP_DEFLATED
    ) as archive:
        for name in POLICY_FILES:
            archive.write(built / "policy" / name, name)


def main() -> int:
    """Write the release's assets into the out dir, or exit 1 naming the file that's missing."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("built", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument(
        "--notes", type=Path, help="also write the Downloads table here"
    )
    args = parser.parse_args()
    try:
        collect(args.version, args.built, args.out)
    except FileNotFoundError as error:
        print(f"{error.filename} is not among the built files", file=sys.stderr)
        return 1
    if args.notes:
        table = downloads(args.version)
        args.notes.write_text(table, encoding="utf-8", newline="\n")
    for path in sorted(args.out.iterdir()):
        print(path.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
