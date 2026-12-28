# /// script
# requires-python = ">=3.15"
# dependencies = []
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/attack.py
# Purpose:   Makes attack/attack.json from a MITRE ATT&CK release, and says what changed
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/attack.py [--ref TAG | --pinned] [--check | --report FILE]
# The default ref is MITRE's latest release. --pinned uses the commit pin.json names. --check
# writes nothing and exits 1 on a difference. --report writes what changed, as Markdown.
"""Make attack/attack.json from a MITRE ATT&CK release."""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

import web

REPO = "mitre-attack/attack-stix-data"
FOLDER = Path(__file__).resolve().parent.parent / "attack"
DATA = "attack.json"
PIN = "pin.json"
# Several times the size of a release, so a larger body is not one.
MAX_BYTES = 256 * 1024 * 1024
# `\d` takes digits of every script.
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
TACTIC = re.compile(r"TA[0-9]{4}")
TAG = re.compile(r"v[0-9]+\.[0-9]+")
COMMIT = re.compile(r"[0-9a-f]{40}")
# What MITRE's terms ask of every copy: the grant and the copyright line.
LICENCE = (
    "hereby grants you a non-exclusive, royalty-free license to use ATT&CK",
    "The MITRE Corporation. This work is reproduced and distributed with the permission",
)


def fetch(url: str) -> bytes:
    """Return the body at url, or raise on a non-200 answer or a body over MAX_BYTES."""
    if not url.startswith(
        ("https://api.github.com/", "https://raw.githubusercontent.com/")
    ):
        raise ValueError(f"{url} is not a GitHub URL")
    headers = {"User-Agent": "hyperi-agent-attack"}
    # Without a token the API's hourly limit is shared by everyone on the runner's address.
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)  # noqa: S310
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError(f"{url} is over {MAX_BYTES} bytes")
    return body


def latest_release() -> str:
    """Return the tag of MITRE's latest release."""
    release = json.loads(fetch(f"https://api.github.com/repos/{REPO}/releases/latest"))
    return release["tag_name"]


def checked_ref(ref: str) -> str:
    """Return ref, or raise when it is not a tag such as v20.2."""
    # The ref goes into a URL, and `../` in it would read another repo.
    if not TAG.fullmatch(ref):
        raise ValueError(f"{ref!r} is not an ATT&CK release tag")
    return ref


def pinned_commit(pin: Mapping[str, str], released: str) -> str:
    """Return a pin's commit, or raise when MITRE's own release tag points at another."""
    # GitHub serves a fork's commits under MITRE's address too.
    if pin["commit"] != released:
        raise ValueError(
            f"{PIN} has {pin['commit']}, and MITRE's {pin['version']} is {released}"
        )
    return released


def pin_text(ref: str, commit: str, files: Mapping[str, str]) -> str:
    """Return the pin beside the files: where they come from, and the hash of each."""
    if not COMMIT.fullmatch(commit):
        raise ValueError(f"{commit!r} is not a commit")
    hashes = {
        name: hashlib.sha256(text.encode("utf-8")).hexdigest()
        for name, text in files.items()
    }
    pin = {"from": REPO, "version": ref, "commit": commit, "hold": [], "files": hashes}
    return json.dumps(pin, indent=2) + "\n"


def checked_name(name: str) -> str:
    """Return name, or raise when it could break a rule name or the pull request's text."""
    # Sysmon rule names split on a comma and an equals sign.
    bad = re.search(r"[,=<>|`@#\[\]]|://", name)
    if not name.strip() or not name.isprintable() or bad or len(name) > 120:
        raise ValueError(f"unexpected characters in the name {name!r}")
    return name


def attack_id(item: Mapping, pattern: re.Pattern[str]) -> str:
    """Return the ATT&CK id of a STIX object, or raise when it has none of that form."""
    for reference in item.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            found = reference.get("external_id", "")
            if pattern.fullmatch(found):
                return found
    raise ValueError(f"{item['id']} has no id like {pattern.pattern}")


def is_retired(item: Mapping) -> bool:
    """Return True when MITRE revoked or deprecated the object."""
    return bool(item.get("revoked") or item.get("x_mitre_deprecated"))


def keyed[T](pairs: Iterable[tuple[str, T]]) -> dict[str, T]:
    """Return a dict of pairs, or raise when a key comes twice."""
    found: dict[str, T] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError(f"{key} appears twice")
        found[key] = value
    return found


def replacement(
    start: str, moved: Mapping[str, str], patterns: Mapping[str, Mapping]
) -> str | None:
    """Return the id of the live technique that replaced start, or None."""
    seen = {start}
    now = start
    while now in moved:
        now = moved[now]
        if now in seen:
            raise ValueError(f"{start} is replaced in a circle")
        if now not in patterns:
            raise ValueError(f"{start} is replaced by {now}, which is missing")
        if not is_retired(patterns[now]):
            return attack_id(patterns[now], TECHNIQUE)
        seen.add(now)
    return None


def tactic_ids(item: Mapping, tactics: Mapping[str, Mapping]) -> list[str]:
    """Return the ids of a live technique's tactics, or raise when it has none."""
    found = {
        attack_id(tactics[phase["phase_name"]], TACTIC)
        for phase in item["kill_chain_phases"]
        if phase["kill_chain_name"] == "mitre-attack"
    }
    if not found:
        raise ValueError(f"{item['id']} has no tactic")
    return sorted(found)


def reduce_bundle(bundle: Mapping) -> dict:
    """Return the version, tactics, live techniques and retired ids of a STIX bundle."""
    objects: Sequence[Mapping] = bundle["objects"]
    collections = [o for o in objects if o["type"] == "x-mitre-collection"]
    if len(collections) != 1:
        raise ValueError(f"the bundle holds {len(collections)} collections, not one")
    tactics = keyed(
        (o["x_mitre_shortname"], o)
        for o in objects
        if o["type"] == "x-mitre-tactic" and not is_retired(o)
    )
    patterns = keyed((o["id"], o) for o in objects if o["type"] == "attack-pattern")
    # MITRE revokes groups and software this way too.
    moved = keyed(
        (o["source_ref"], o["target_ref"])
        for o in objects
        if o.get("relationship_type") == "revoked-by" and o["source_ref"] in patterns
    )

    techniques: dict[str, dict] = {}
    retired: dict[str, dict] = {}
    for stix_id, item in patterns.items():
        technique = attack_id(item, TECHNIQUE)
        if technique in techniques or technique in retired:
            raise ValueError(f"{technique} appears twice")
        name = checked_name(item["name"])
        if is_retired(item):
            now = replacement(stix_id, moved, patterns)
            retired[technique] = {"name": name, "now": now}
        else:
            found = tactic_ids(item, tactics)
            techniques[technique] = {"name": name, "tactics": found}
    if not techniques:
        raise ValueError("the bundle holds no live technique")
    # A label gives a sub-technique's parent too, so each needs one to look up.
    orphans = [t for t in techniques if t.split(".")[0] not in techniques]
    if orphans:
        raise ValueError(f"sub-techniques with no live parent: {sorted(orphans)}")
    return {
        "attack_version": collections[0]["x_mitre_version"],
        "tactics": keyed(
            (attack_id(o, TACTIC), checked_name(o["name"])) for o in tactics.values()
        ),
        "techniques": techniques,
        "retired": retired,
    }


def render(data: Mapping) -> str:
    """Return attack.json's text, one line an id, so a new version reads as a diff."""
    parts = [f'  "attack_version": {json.dumps(data["attack_version"])}']
    for key in ("tactics", "techniques", "retired"):
        rows = [
            f"    {json.dumps(k)}: {json.dumps(v)}"
            for k, v in sorted(data[key].items())
        ]
        parts.append(f'  "{key}": {{\n' + ",\n".join(rows) + "\n  }")
    return "{\n" + ",\n".join(parts) + "\n}\n"


def report(old: Mapping, new: Mapping) -> str:
    """Return what changed between two versions, as Markdown."""
    before, after, gone = old["techniques"], new["techniques"], new["retired"]
    known = old["retired"] | before
    still = sorted(old["retired"].keys() & gone.keys())
    both = sorted(before.keys() & after.keys())
    sections = {
        "Retired": [
            f"{i} {before[i]['name']}: now {gone[i]['now'] or 'nothing, so check by hand'}"
            for i in sorted(before.keys() & gone.keys())
        ],
        "Replacement changed": [
            f"{i} {gone[i]['name']}: {old['retired'][i]['now'] or 'nothing'}"
            f" to {gone[i]['now'] or 'nothing, so check by hand'}"
            for i in still
            if old["retired"][i]["now"] != gone[i]["now"]
        ],
        "Missing from the release, so check by hand": [
            f"{i} {known[i]['name']}"
            for i in sorted(known.keys() - after.keys() - gone.keys())
        ],
        "New, so decide which rules cover them": [
            f"{i} {after[i]['name']}" for i in sorted(after.keys() - before.keys())
        ],
        "Renamed": [
            f"{i} {before[i]['name']}: now {after[i]['name']}"
            for i in both
            if before[i]["name"] != after[i]["name"]
        ],
        "Tactics changed": [
            f"{i} {after[i]['name']}: {' '.join(before[i]['tactics'])}"
            f" to {' '.join(after[i]['tactics'])}"
            for i in both
            if before[i]["tactics"] != after[i]["tactics"]
        ],
        "Tactic names changed": [
            f"{i}: {old['tactics'].get(i, 'none')} to {new['tactics'].get(i, 'none')}"
            for i in sorted(old["tactics"].keys() | new["tactics"].keys())
            if old["tactics"].get(i) != new["tactics"].get(i)
        ],
    }
    lines = [f"ATT&CK {old['attack_version']} to {new['attack_version']}."]
    for title, rows in sections.items():
        if rows:
            lines += ["", f"{title} ({len(rows)}):", "", *(f"- {row}" for row in rows)]
    return "\n".join(lines) + "\n"


def make(ref: str, bundle: bytes, licence: bytes) -> dict[str, str]:
    """Return the text of each file in attack/, or raise on anything damaged."""
    new = reduce_bundle(json.loads(bundle))
    if f"v{new['attack_version']}" != ref:
        raise ValueError(f"{ref} holds version {new['attack_version']}")
    terms = licence.decode("utf-8").replace("\r\n", "\n")
    if not all(part in " ".join(terms.split()) for part in LICENCE):
        raise ValueError(f"the licence in {ref} is not MITRE's ATT&CK licence")
    return {DATA: render(new), "LICENSE-MITRE.txt": terms}


def stale_files(folder: Path, wanted: Mapping[str, str]) -> list[str]:
    """Return the names of the files in folder that differ from wanted, byte for byte."""
    return [
        name
        for name, text in wanted.items()
        if not (folder / name).exists()
        or (folder / name).read_bytes() != text.encode("utf-8")
    ]


def main() -> int:
    """Write or check the files in attack/, and report what changed."""
    parser = argparse.ArgumentParser(description=__doc__)
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--ref", help="a release tag, such as v20.2")
    which.add_argument(
        "--pinned", action="store_true", help="the commit pin.json names"
    )
    what = parser.add_mutually_exclusive_group()
    what.add_argument(
        "--check", action="store_true", help="write nothing, fail on a difference"
    )
    what.add_argument("--report", type=Path, help="write what changed to this file")
    args = parser.parse_args()

    target = FOLDER / DATA
    old = json.loads(target.read_text(encoding="utf-8")) if target.exists() else None
    if args.pinned:
        pin = json.loads((FOLDER / PIN).read_text(encoding="utf-8"))
        ref = checked_ref(pin["version"])
        commit = pinned_commit(pin, web.tag_commit(REPO, ref, fetch))
    else:
        ref = checked_ref(args.ref or latest_release())
        commit = web.tag_commit(REPO, ref, fetch)
    raw = f"https://raw.githubusercontent.com/{REPO}/{commit}"
    wanted = make(
        ref,
        fetch(f"{raw}/enterprise-attack/enterprise-attack.json"),
        fetch(f"{raw}/LICENSE.txt"),
    )
    wanted[PIN] = pin_text(ref, commit, wanted)
    stale = stale_files(FOLDER, wanted)
    if args.check and stale:
        print(f"differ from ATT&CK {ref}: {', '.join(stale)}", file=sys.stderr)
        print("run: uv run scripts/attack.py", file=sys.stderr)
        return 1
    if args.report and old is not None:
        text = report(old, json.loads(wanted[DATA]))
        text += "".join(
            f"\n{name} changed.\n" for name in stale if name not in (DATA, PIN)
        )
        args.report.write_text(text, encoding="utf-8", newline="\n")
    FOLDER.mkdir(exist_ok=True)
    for name in stale:
        (FOLDER / name).write_text(wanted[name], encoding="utf-8", newline="\n")
    print(f"ATT&CK {ref}: {len(stale)} of {len(wanted)} files updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
