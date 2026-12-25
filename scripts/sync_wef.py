# /// script
# requires-python = ">=3.15"
# dependencies = []
# ///
# Project:   hyperi-agent
# File:      scripts/sync_wef.py
# Purpose:   Copies the WEF query lists the Windows agent embeds from an edge-integration-windows release
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/sync_wef.py [--ref TAG | --pinned] [--check]
# The default ref is edge-integration-windows' latest release. --pinned uses the tag the copies
# name. --check writes nothing and exits 1 when a copy differs from that release.

import argparse
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from pathlib import Path

REPO = "hyperi-io/edge-integration-windows"
ASSETS = Path(__file__).resolve().parent.parent / "crates" / "agent-windows" / "assets"
NAMES = ("low", "medium", "high", "overlay-dc", "overlay-sql", "overlay-webserver")
HEADER = "<!-- Regenerate from edge-integration-windows wef/{file} at {ref} with scripts/sync_wef.py, never edit here. -->"
# Seconds before each new try, for when GitHub's CDN is out of connections.
WAITS = (2, 5, 15)


def fetch(url: str) -> bytes:
    """Return the body at url, trying again after a 5xx answer or a lost connection."""
    if not url.startswith(
        ("https://api.github.com/", "https://raw.githubusercontent.com/")
    ):
        raise ValueError(f"{url} is not a GitHub URL")
    headers = {"User-Agent": "hyperi-agent-sync-wef"}
    # Without a token the API's hourly limit is shared by everyone on the runner's address.
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310
    return retry(request, WAITS)


def read(request: urllib.request.Request) -> bytes:
    """Return the body of one answer, failing on any but a 200."""
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
        return response.read()


def retry(request: urllib.request.Request, waits: Sequence[float]) -> bytes:
    """Return the body, asking again after each wait while the fault may pass."""
    for wait in waits:
        try:
            return read(request)
        except (OSError, http.client.HTTPException) as error:
            if isinstance(error, urllib.error.HTTPError) and error.code < 500:
                raise
            print(f"{error}, trying again in {wait} s", file=sys.stderr)
        time.sleep(wait)
    return read(request)


def latest_release() -> str:
    """Return the tag of the source repo's latest release."""
    release = json.loads(fetch(f"https://api.github.com/repos/{REPO}/releases/latest"))
    return release["tag_name"]


def pinned_ref() -> str:
    """Return the one tag every copy's header names, or raise if they disagree."""
    refs = set()
    for name in NAMES:
        first = (
            (ASSETS / f"hyperi-wef-{name}.xml")
            .read_text(encoding="utf-8")
            .splitlines()[0]
        )
        refs.add(first.split(" at ", 1)[1].split(" ", 1)[0])
    if len(refs) != 1:
        raise ValueError(f"the copies name more than one ref: {sorted(refs)}")
    ref = refs.pop()
    # A pull request writes this text, and `../` in it would check against another repo.
    if not re.fullmatch(r"v\d+\.\d+\.\d+", ref):
        raise ValueError(f"the copies name {ref!r}, which is not a release tag")
    return ref


def render(name: str, ref: str) -> str:
    """Return our copy of one list at ref: our header in place of the source's first line."""
    file = f"hyperi-wef-{name}.xml"
    source = fetch(f"https://raw.githubusercontent.com/{REPO}/{ref}/wef/{file}").decode(
        "utf-8"
    )
    body = source.split("\n", 1)[1]
    return HEADER.format(file=file, ref=ref) + "\n" + body


def main() -> int:
    """Write or check the six copies, or exit 1 naming each copy that differs."""
    parser = argparse.ArgumentParser(description=__doc__)
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--ref", help="a tag or commit of the source repo")
    which.add_argument("--pinned", action="store_true", help="the tag the copies name")
    parser.add_argument(
        "--check", action="store_true", help="write nothing, fail on a difference"
    )
    args = parser.parse_args()
    ref = args.ref or (pinned_ref() if args.pinned else latest_release())

    stale = []
    for name in NAMES:
        path = ASSETS / f"hyperi-wef-{name}.xml"
        wanted = render(name, ref)
        if path.read_text(encoding="utf-8") == wanted:
            continue
        stale.append(path.name)
        if not args.check:
            path.write_text(wanted, encoding="utf-8", newline="\n")

    if args.check and stale:
        print(f"differ from {REPO} {ref}: {', '.join(stale)}", file=sys.stderr)
        print("run: uv run scripts/sync_wef.py", file=sys.stderr)
        return 1
    print(
        f"{len(NAMES) - len(stale)} of {len(NAMES)} match {ref}"
        if args.check
        else f"{len(stale)} updated to {ref}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
