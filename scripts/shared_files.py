# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema>=4.26.0,<5"]
# ///
# Project:   hyperi-agent
# File:      scripts/shared_files.py
# Purpose:   Checks files copied from another repo against their pin, and moves them to a new commit
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/shared_files.py check PIN ...
#        uv run scripts/shared_files.py update PIN --report FILE [--commit SHA]
"""Check files copied from another repo against their pin, and move them to a new commit.

A pin is a JSON file beside the copies: the repo and commit they come from, and each one's hash by
its path, which is the same in both repos. `update` takes the newest release, or a commit on main.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path, PurePosixPath
from typing import Any

import web

import rules

REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
KEYS = {"from", "version", "commit", "hold", "files"}

type Pin = dict[str, Any]
type Fetch = Callable[[str], bytes]


def fetch(url: str) -> bytes:
    """Return the body at a GitHub URL."""
    headers = {"User-Agent": "hyperi-shared-files"}
    # Without a token the API's hourly limit is shared by everyone on the runner's address.
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    return web.retry(urllib.request.Request(url, headers=headers))  # noqa: S310


def digest(body: bytes) -> str:
    """Return the hash a pin holds for a file."""
    return hashlib.sha256(body).hexdigest()


def read_pin(path: Path) -> Pin:
    """Return a pin, or raise when it could name another repo or a path outside its folder."""
    pin = json.loads(path.read_text(encoding="utf-8"))
    if set(pin) != KEYS:
        raise ValueError(
            f"{path}: a pin has {', '.join(sorted(KEYS))} and nothing else"
        )
    if not REPO.fullmatch(pin["from"]) or not COMMIT.fullmatch(pin["commit"]):
        raise ValueError(f"{path}: `from` or `commit` is malformed")
    for name in pin["files"]:
        parts = PurePosixPath(name).parts
        if not parts or parts[0] == "/" or ".." in parts or "\\" in name:
            raise ValueError(f"{path}: {name!r} is outside the pin's folder")
    return pin


def pin_faults(path: Path) -> Iterator[str]:
    """Yield each copy that differs from its pin, and each held id that no drop can have."""
    pin = read_pin(path)
    for name, want in pin["files"].items():
        copy = path.parent / name
        if not copy.exists():
            yield f"{copy} is missing"
        elif digest(copy.read_bytes()) != want:
            yield f"{copy} differs from {pin['from']} {pin['version']}: change it there"
    collected = rules.rules_of(rules.load(path.parent), "collect")
    for one in pin["hold"]:
        if one in collected:
            yield f"{path}: {one} collects events, and `hold` is for drops"


def target(pin: Pin, commit: str | None, get: Fetch) -> tuple[str, str] | None:
    """Return the version and commit to move to, or None when the pin is there or past it."""
    api = f"https://api.github.com/repos/{pin['from']}"

    def compare(base: str, head: str) -> dict:
        return json.loads(get(f"{api}/compare/{base}...{head}"))

    tag = json.loads(get(f"{api}/releases/latest"))["tag_name"]
    if not TAG.fullmatch(tag):
        raise ValueError(f"{tag!r} is not a release tag")
    if commit is None:
        sha = json.loads(get(f"{api}/commits/{tag}"))["sha"]
        # A commit taken by hand can be newer than the release.
        if compare(pin["commit"], sha)["status"] in ("behind", "identical"):
            return None
        return tag, sha
    if not COMMIT.fullmatch(commit):
        raise ValueError(f"{commit!r} is not a whole commit id")
    if compare(commit, "main")["status"] not in ("ahead", "identical"):
        raise ValueError(f"{commit} is not on {pin['from']}'s main")
    ahead = compare(tag, commit)["ahead_by"]
    return (f"{tag}+{ahead}" if ahead else tag), commit


def update(path: Path, commit: str | None, get: Fetch) -> str | None:
    """Move a pin's files, and return what changes as Markdown, or None when nothing does."""
    pin, folder = read_pin(path), path.parent
    found = target(pin, commit, get)
    if found is None:
        return None
    version, sha = found
    raw = f"https://raw.githubusercontent.com/{pin['from']}/{sha}"
    bodies = {name: get(f"{raw}/{name}") for name in pin["files"]}
    moved = [
        name for name, body in bodies.items() if digest(body) != pin["files"][name]
    ]
    if not moved:
        return None
    before = rules.load(folder)
    for name in moved:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(bodies[name])
    files = {name: digest(body) for name, body in bodies.items()}
    new = pin | {"version": version, "commit": sha, "files": files}
    path.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8", newline="\n")
    after = rules.load(folder)
    if found := rules.faults(after):
        raise ValueError(
            "the new files fail the checks here, so the checks may need their update first:\n"
            + "\n".join(found)
        )
    text, cut = rules.report(before, after)
    where = f"https://github.com/{pin['from']}/compare/{pin['commit']}...{sha}"
    parts = [
        f"{pin['from']} {pin['version']} to {version}: {where}",
        text.rstrip(),
        "## Files\n\n" + "\n".join(f"- `{name}`" for name in moved),
    ]
    if cut:
        parts[1] += (
            "\n\nThis fails its check until the text here says why each one goes, as a line `collect <id>: <reason>`."
        )
    if pin["hold"]:
        drops = rules.rules_of(after, "noise")
        held = [
            f"- `{one}`{'' if one in drops else ', which is gone'}"
            for one in pin["hold"]
        ]
        parts.append("## Still held back\n\n" + "\n".join(held))
    parts.append("Merging this releases the repo. Run its review for a release first.")
    return "\n\n".join(parts) + "\n"


def main() -> int:
    """Check pins, or update one."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="hold each copy to its pin")
    check.add_argument("pins", nargs="+", type=Path)
    move = commands.add_parser("update", help="take the newest release")
    move.add_argument("pin", type=Path)
    move.add_argument("--commit", help="a commit on main to take in its place")
    move.add_argument("--report", type=Path, required=True, help="written on a change")
    args = parser.parse_args()
    if args.command == "check":
        found = [fault for path in args.pins for fault in pin_faults(path)]
        print("\n".join(found or ["every copy matches its pin"]))
        return 1 if found else 0
    text = update(args.pin, args.commit or None, fetch)
    if text is None:
        print(f"{args.pin} has nothing newer to take")
        return 0
    args.report.write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
