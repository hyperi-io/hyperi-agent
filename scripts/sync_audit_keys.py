# /// script
# requires-python = ">=3.15"
# dependencies = []
# ///
# Project:   hyperi-agent
# File:      scripts/sync_audit_keys.py
# Purpose:   Makes labels/audit-keys.csv from the audit rules of an edge-integration-linux release
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/sync_audit_keys.py [--ref TAG | --pinned] [--check]
# The default ref is edge-integration-linux's latest release. --pinned uses the tag the table
# names. --check writes nothing and exits 1 when the table differs from that release.
"""Make labels/audit-keys.csv from an edge-integration-linux release."""

import argparse
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path

from sync_wef import fetch

REPO = "hyperi-io/edge-integration-linux"
ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "labels" / "audit-keys.csv"
HEADING = "key,technique_ids (edge-integration-linux {ref})"
LEVELS = ("low", "medium", "high", "internet")
KEY = re.compile(r"\s(?:-k |-F key=)([A-Za-z0-9_.-]+)(?=\s|$)")
TECHNIQUE = re.compile(r"(T[0-9]{4}(?:\.[0-9]{3})?)_")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")


def checked_ref(ref: str) -> str:
    """Return ref, or raise when it is not a release tag."""
    # The ref goes into a URL, and `../` in it would read another repo.
    if not TAG.fullmatch(ref):
        raise ValueError(f"{ref!r} is not a release tag")
    return ref


def pinned_ref() -> str:
    """Return the release tag the table names."""
    heading = TABLE.read_text(encoding="utf-8").splitlines()[0]
    return heading.rsplit(" ", 1)[-1].removesuffix(")")


def rules(path: str, ref: str) -> list[str]:
    """Return the lines that set a rule in one of the release's rule files."""
    url = f"https://raw.githubusercontent.com/{REPO}/{ref}/rules/{path}"
    lines = fetch(url).decode("utf-8").splitlines()
    # The columns are lined up with spaces that differ between the two forms.
    return [" ".join(line.split()) for line in lines if line.startswith("-")]


def key_and_ids(plain: str, labelled: str) -> tuple[str, list[str]] | None:
    """Return a rule's plain key and its technique ids, or None when it labels no event.

    Raises:
        ValueError: The two lines differ by more than their keys.
    """
    if KEY.sub("", plain) != KEY.sub("", labelled):
        raise ValueError(f"not the same rule: {plain!r} and {labelled!r}")
    ids = [found[1] for key in KEY.findall(labelled) if (found := TECHNIQUE.match(key))]
    is_silent = re.search(r"-a \S*(?:never|exclude)", plain)
    if is_silent or not ids:
        return None
    # A second key, such as `susp_activity`, is on rules for many techniques.
    return KEY.findall(plain)[0], ids


def table(ref: str, retired: Mapping[str, Mapping]) -> str:
    """Return the table for a release, with each retired id as its replacement."""
    found: dict[str, set[str]] = {}
    for level in LEVELS:
        # The release holds every rule twice: with plain keys, and with ids in them.
        name = f"hyperi-audit-{level}.rules"
        both = zip(rules(name, ref), rules(f"attack-labels/{name}", ref), strict=True)
        for plain, labelled in both:
            if read := key_and_ids(plain, labelled):
                key, ids = read
                now = {retired[i]["now"] if i in retired else i for i in ids}
                found.setdefault(key, set()).update(now - {None})
    rows = [f"{key},{' '.join(sorted(ids))}" for key, ids in sorted(found.items())]
    return "\n".join([HEADING.format(ref=ref), *rows]) + "\n"


def main() -> int:
    """Write or check the table."""
    parser = argparse.ArgumentParser(description=__doc__)
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--ref", help="a release tag of the source repo")
    which.add_argument("--pinned", action="store_true", help="the tag the table names")
    parser.add_argument(
        "--check", action="store_true", help="write nothing, fail on a difference"
    )
    args = parser.parse_args()
    ref = args.ref or (pinned_ref() if args.pinned else None)
    if ref is None:
        latest = f"https://api.github.com/repos/{REPO}/releases/latest"
        ref = json.loads(fetch(latest))["tag_name"]

    data = json.loads((ROOT / "attack" / "attack.json").read_text(encoding="utf-8"))
    wanted = table(checked_ref(ref), data["retired"])
    held = TABLE.read_text(encoding="utf-8") if TABLE.exists() else ""
    # A release that changes no key leaves the table as it is.
    if held.splitlines()[1:] == wanted.splitlines()[1:]:
        print(f"{TABLE.name} has the keys of {REPO} {ref}")
        return 0
    if args.check:
        print(f"{TABLE.name} differs from {REPO} {ref}", file=sys.stderr)
        print("run: uv run scripts/sync_audit_keys.py", file=sys.stderr)
        return 1
    TABLE.write_text(wanted, encoding="utf-8", newline="\n")
    print(f"{len(wanted.splitlines()) - 1} keys from {REPO} {ref}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
