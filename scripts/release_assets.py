# /// script
# requires-python = ">=3.15"
# dependencies = []
# ///
# Project:   hyperi-agent
# File:      scripts/release_assets.py
# Purpose:   Fetches a release's published installers under the versioned names its GitHub release carries
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/release_assets.py <version> <channel> <out dir>
# Each file is checked against the SHA256SUMS or feed.json published beside it before it is kept.

import argparse
import hashlib
import json
import sys
import urllib.request
import zipfile
from pathlib import Path

DOWNLOADS = "https://downloads.hyperi.io/hyperi-agent"
ARCHES = ("x86_64", "aarch64")
# macOS ships for Apple silicon only.
MACOS_ARCHES = ("aarch64",)
DOWNLOADS_HEADING = "## Downloads"
POLICY_FILES = (
    "admx/hyperi-agent.admx",
    "admx/en-US/hyperi-agent.adml",
    "jamf/io.hyperi.agent.json",
    "jamf/io.hyperi.agent.example.mobileconfig",
)


def fetch(url: str) -> bytes:
    """Return the body at url, failing on any non-200 answer."""
    if not url.startswith(f"{DOWNLOADS}/"):
        raise ValueError(f"{url} is not under {DOWNLOADS}")
    # downloads.hyperi.io answers 403 to urllib's default User-Agent.
    headers = {"User-Agent": "hyperi-agent-release"}
    request = urllib.request.Request(url, headers=headers)  # noqa: S310
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return response.read()


def published_sums(folder: str) -> dict[str, str]:
    """Return the published SHA256SUMS in folder as file name to hex digest."""
    sums = {}
    for line in fetch(f"{folder}/SHA256SUMS").decode().splitlines():
        digest, name = line.split(maxsplit=1)
        sums[name.lstrip("*")] = digest
    return sums


def unix_assets(version: str, base: str) -> dict[str, tuple[str, str]]:
    """Map each Linux and macOS asset name to its published URL and SHA-256."""
    linux, macos = f"{base}/linux/v{version}", f"{base}/macos/v{version}"
    renames = {
        (linux, "hyperi-agent_amd64.deb"): f"hyperi-agent_{version}_amd64.deb",
        (linux, "hyperi-agent_arm64.deb"): f"hyperi-agent_{version}_arm64.deb",
    }
    for arch in ARCHES:
        renames[(linux, f"hyperi-agent.{arch}.rpm")] = (
            f"hyperi-agent-{version}.{arch}.rpm"
        )
        renames[(linux, f"hyperi-agent_{arch}.apk")] = (
            f"hyperi-agent-{version}-{arch}.apk"
        )
    for os_name, folder, arches in (
        ("linux", linux, ARCHES),
        ("macos", macos, MACOS_ARCHES),
    ):
        for arch in arches:
            for ext in ("tar.gz", "cdx.json"):
                published = f"hyperi-agent-{os_name}-{arch}.{ext}"
                renames[(folder, published)] = (
                    f"hyperi-agent-{version}-{os_name}-{arch}.{ext}"
                )
    sums = {folder: published_sums(folder) for folder in (linux, macos)}
    return {
        asset: (f"{folder}/{name}", sums[folder][name])
        for (folder, name), asset in renames.items()
    }


def downloads(version: str) -> str:
    """Return the release notes' Downloads table, which GitHub shows above the folded assets."""
    tag = f"https://github.com/hyperi-io/hyperi-agent/releases/download/v{version}"

    v = version
    # (platform, [(link text, asset name)])
    rows = [
        (
            "Windows",
            [(f"hyperi-agent-{v}.msi", f"hyperi-agent-{v}.msi")],
        ),
        (
            "Debian, Ubuntu",
            [
                ("amd64", f"hyperi-agent_{v}_amd64.deb"),
                ("arm64", f"hyperi-agent_{v}_arm64.deb"),
            ],
        ),
        ("RHEL, Fedora, SUSE", [(a, f"hyperi-agent-{v}.{a}.rpm") for a in ARCHES]),
        ("Alpine", [(a, f"hyperi-agent-{v}-{a}.apk") for a in ARCHES]),
        (
            "Any Linux distro",
            [(a, f"hyperi-agent-{v}-linux-{a}.tar.gz") for a in ARCHES],
        ),
        (
            "macOS",
            [
                ("Apple silicon", f"hyperi-agent-{v}-macos-{a}.tar.gz")
                for a in MACOS_ARCHES
            ],
        ),
        (
            "Group Policy and Jamf",
            [("policy templates", f"hyperi-agent-{v}-policy-templates.zip")],
        ),
    ]
    lines = [
        f"| {platform} | {', '.join(f'[{text}]({tag}/{name})' for text, name in files)} |"
        for platform, files in rows
    ]
    guide = "https://github.com/hyperi-io/hyperi-agent/blob/main/docs/install.md"
    return (
        f"{DOWNLOADS_HEADING}\n\n| Platform | File |\n|---|---|\n"
        + "\n".join(lines)
        + f"\n\nFleets install from the package repos, Intune, Group Policy or an MDM: [install]({guide}).\n"
    )


def main() -> int:
    """Write the release's assets into the out dir, or exit 1 naming the file that failed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("channel")
    parser.add_argument("out", type=Path)
    parser.add_argument(
        "--notes", type=Path, help="also write the Downloads table here"
    )
    args = parser.parse_args()
    version: str = args.version
    if args.notes:
        args.notes.write_text(downloads(version), encoding="utf-8", newline="\n")
    base = DOWNLOADS if args.channel == "release" else f"{DOWNLOADS}/{args.channel}"
    windows = f"{base}/windows/v{version}"
    args.out.mkdir(parents=True, exist_ok=True)

    msi = f"hyperi-agent-{version}.msi"
    feed = json.loads(fetch(f"{windows}/feed.json"))
    if feed["msi"] != msi:
        print(f"feed.json names {feed['msi']}, not {msi}", file=sys.stderr)
        return 1
    assets = unix_assets(version, base)
    assets[msi] = (f"{windows}/{msi}", feed["sha256"].lower())

    for asset, (url, digest) in assets.items():
        body = fetch(url)
        if hashlib.sha256(body).hexdigest() != digest:
            print(f"{url} does not match its published SHA-256", file=sys.stderr)
            return 1
        (args.out / asset).write_bytes(body)

    # The SBOM and the policy templates have no published sum, so they come over as served.
    sbom = fetch(f"{windows}/hyperi-agent-{version}.cdx.json")
    (args.out / f"hyperi-agent-{version}-windows-x86_64.cdx.json").write_bytes(sbom)
    templates = args.out / f"hyperi-agent-{version}-policy-templates.zip"
    with zipfile.ZipFile(templates, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in POLICY_FILES:
            archive.writestr(name, fetch(f"{windows}/policy/{name}"))

    for path in sorted(args.out.iterdir()):
        print(path.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
