#!/usr/bin/env python3
#
# Project:   hyperi-agent
# File:      scripts/mac_check.py
# Purpose:   Runs a release or a local build of the agent on a Mac over ssh, bounded, then cleans up
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Test the agent on any Mac reachable over ssh, a leased one included, installing nothing.

Everything happens as the ssh user in ~/hyperi-agent-check on the Mac. `run` ends its
script's whole process group after the time limit, as the agent reads SIGHUP as a reload
and outlives a closed ssh session. The Mac half is scripts/mac-check-remote.sh.

    scripts/mac_check.py USER@HOST setup [--tag vX.Y.Z]   the release tarball, default the latest
    scripts/mac_check.py USER@HOST binary PATH            a locally built macOS binary instead
    scripts/mac_check.py USER@HOST put FILE...            configs and fixtures into the folder
    scripts/mac_check.py USER@HOST run SECONDS SCRIPT     a shell script, run in the folder
    scripts/mac_check.py USER@HOST stop                   end whatever a run left
    scripts/mac_check.py USER@HOST clean                  stop, then remove the folder
"""

import argparse
import shlex
import subprocess
import sys
from pathlib import Path

FOLDER = "hyperi-agent-check"
REMOTE = Path(__file__).with_name("mac-check-remote.sh")
RELEASES = "https://github.com/hyperi-io/hyperi-agent/releases/download"


def ssh(host: str, shell: str, stdin: bytes | None = None) -> int:
    """Run the `shell` line on the host, its output passed through, and return its status."""
    return subprocess.run(["ssh", host, shell], input=stdin, check=False).returncode


def remote(host: str, *args: str) -> int:
    """Run the Mac half with `args`, each quoted, as ssh hands the host one shell line."""
    line = shlex.join(["bash", "-s", "--", *args])
    return ssh(host, line, stdin=REMOTE.read_bytes())


def copy(host: str, files: list[Path], target: str) -> int:
    """Copy files to `target` under the folder, and return scp's exit status."""
    if ssh(host, f"mkdir -p ~/{FOLDER}/state"):
        return 1
    paths = [str(file) for file in files]
    return subprocess.run(
        ["scp", "-q", *paths, f"{host}:{FOLDER}/{target}"], check=False
    ).returncode


def latest_tag() -> str:
    """Return the newest release's tag, as `gh` reports it."""
    found = subprocess.run(
        ["gh", "release", "view", "--json", "tagName", "-q", ".tagName"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return found.stdout.strip()


def setup(host: str, tag: str) -> int:
    """Unpack the release tarball for the Mac's architecture into the folder."""
    version = tag.removeprefix("v")
    asset = f"{RELEASES}/{tag}/hyperi-agent-{version}-macos-$arch.tar.gz"
    fetch = (
        'arch=$(uname -m); [ "$arch" = arm64 ] && arch=aarch64; '
        f"mkdir -p ~/{FOLDER}/state && cd ~/{FOLDER} && "
        f'curl -fsSL "{asset}" | tar -xzf - hyperi-agent && ./hyperi-agent --version'
    )
    return ssh(host, fetch)


def parse() -> argparse.Namespace:
    """Return the command line, parsed."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("host", help="USER@HOST, as ssh takes it")
    commands = parser.add_subparsers(dest="command", required=True)
    setup_args = commands.add_parser("setup", help="the release tarball for the Mac")
    setup_args.add_argument("--tag", help="a release tag, default the latest")
    binary_args = commands.add_parser("binary", help="a locally built macOS binary")
    binary_args.add_argument("path", type=Path)
    put_args = commands.add_parser("put", help="files into the folder")
    put_args.add_argument("files", type=Path, nargs="+")
    run_args = commands.add_parser("run", help="a shell script in the folder, bounded")
    run_args.add_argument("seconds", type=int)
    run_args.add_argument("script")
    commands.add_parser("stop", help="end whatever a run left")
    commands.add_parser("clean", help="stop, then remove the folder")
    return parser.parse_args()


def main() -> int:
    """Run the command the arguments name, and return its exit status."""
    args = parse()
    match args.command:
        case "setup":
            return setup(args.host, args.tag or latest_tag())
        case "binary":
            if copy(args.host, [args.path], "hyperi-agent"):
                return 1
            return ssh(args.host, f"~/{FOLDER}/hyperi-agent --version")
        case "put":
            return copy(args.host, args.files, "")
        case "run":
            return remote(args.host, "run", str(args.seconds), args.script)
        case _:
            return remote(args.host, args.command)


if __name__ == "__main__":
    sys.exit(main())
