# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/shared_files.py
# Purpose:   Checks files copied from another repo against their pin, and moves them to a new commit
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/shared_files.py check [--upstream] PIN
#        uv run scripts/shared_files.py update PIN --report FILE [--commit SHA]
"""Check files copied from another repo against their pin, and move them to a new commit.

A pin is a JSON file beside the copies: the repo and commit they come from, and each one's hash by
its path, which is the same in both repos. A folder in `folders` is copied whole. `update` takes the
newest release, or a commit on main.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

# A compiled module beside the copies would be a file no pin lists.
sys.dont_write_bytecode = True

import web  # noqa: E402

import rules  # noqa: E402

# The repos a pin may name, as `update` runs the scripts it fetches. MITRE's has data alone.
HOMES = ("hyperi-io/hyperi-agent", "mitre-attack/attack-stix-data")
COMMIT = re.compile(r"[0-9a-f]{40}")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
# A release, or a commit that many past one.
VERSION = re.compile(r"(v[0-9]+(?:\.[0-9]+)+)(?:\+([1-9][0-9]*))?")
KEYS = {"from", "version", "commit", "hold", "files"}
# What git calls a file that is no link and no program.
PLAIN = "100644"
# The workflow a repo runs, and the pinned copy it is made from.
WORKFLOW = "rules/workflow/shared-files.yml"
RUNS = ".github/workflows/shared-files.yml"
# Files read at once, as a pin can have hundreds.
READERS = 8

type Pin = dict[str, Any]
type Fetch = Callable[[str], bytes]


def fetch(url: str) -> bytes:
    """Return the body at a GitHub URL."""
    request = urllib.request.Request(  # noqa: S310
        url, headers={"User-Agent": "hyperi-shared-files"}
    )
    # Without a token the API's hourly limit is shared by everyone on the runner's address.
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # A redirect can lead to another host.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    return web.retry(request)


def digest(body: bytes) -> str:
    """Return the hash a pin holds for a file."""
    return hashlib.sha256(body).hexdigest()


def read_pin(path: Path) -> Pin:
    """Return a pin, or raise when it names another repo or a path outside its folder."""
    pin = rules.parse(path.read_text(encoding="utf-8"))
    if set(pin) - {"folders"} != KEYS:
        raise ValueError(
            f"{path}: a pin has {', '.join(sorted(KEYS))}, maybe folders, and no more"
        )
    if pin["from"] not in HOMES:
        raise ValueError(f"{path}: the pin's `from` is not one of {', '.join(HOMES)}")
    for key, form in (("version", VERSION), ("commit", COMMIT)):
        if not form.fullmatch(pin[key]):
            raise ValueError(f"{path}: the pin's `{key}` is malformed")
    pin.setdefault("folders", [])
    for name in [*pin["files"], *pin["folders"]]:
        if not is_inside(name):
            raise ValueError(f"{path}: {name!r} is outside the pin's folder")
    return pin


def is_inside(name: str) -> bool:
    """Return True for a path that stays in the folder it is joined to."""
    path = PurePosixPath(name)
    is_plain = path.as_posix() == name and "\\" not in name
    return is_plain and name != "." and path.parts[0] != "/" and ".." not in path.parts


def place(folder: Path, name: str) -> Path:
    """Return where a copy goes, or raise when it is a link or is reached by one."""
    copy = folder / name
    if copy.resolve() != folder.resolve() / name:
        raise ValueError(
            f"{copy} goes through a link, and may be outside the pin's folder"
        )
    return copy


def is_in_folders(pin: Pin, name: str) -> bool:
    """Return True for a file in a folder the pin copies whole."""
    return any(is_under(name, one) for one in pin["folders"])


def is_under(name: str, folder: str) -> bool:
    """Return True for a file somewhere below a folder."""
    return PurePosixPath(folder) in PurePosixPath(name).parents


def listed(pin: Pin, commit: str, get: Fetch) -> set[str]:
    """Return the files at a commit that the pin copies: those it names, and all in its folders."""
    url = f"https://api.github.com/repos/{pin['from']}/git/trees/{commit}?recursive=1"
    tree = json.loads(get(url))
    if tree["truncated"]:
        raise ValueError(f"GitHub lists only part of {commit}")
    there = {row["path"]: row["mode"] for row in tree["tree"] if row["type"] != "tree"}
    copied = {
        name for name in there if name in pin["files"] or is_in_folders(pin, name)
    }
    for name in copied:
        if there[name] != PLAIN or not is_inside(name):
            raise ValueError(f"{name!r} at {commit} is not a plain file")
    for one in pin["folders"]:
        if not any(is_under(name, one) for name in copied):
            raise ValueError(f"{one} has no file at {commit}")
    return copied


def pin_faults(path: Path) -> Iterator[str]:
    """Yield each copy that differs from its pin or isn't in it, and each held id no drop can have."""
    pin, folder = read_pin(path), path.parent
    for name, want in pin["files"].items():
        copy = place(folder, name)
        if not copy.exists():
            yield f"{copy} is missing"
        elif digest(copy.read_bytes()) != want:
            yield f"{copy} differs from {pin['from']} {pin['version']}: change it there"
    for copy in sorted(folder.rglob("*")):
        name = copy.relative_to(folder).as_posix()
        is_folder = copy.is_dir() and not copy.is_symlink()
        if is_folder or copy == path or name in pin["files"]:
            continue
        # A page about the files is read by nobody's build.
        if copy.suffix != ".md" or is_in_folders(pin, name):
            yield f"{copy} isn't in {path}, so nothing holds it to {pin['from']}"
    runs, want = folder.resolve().parent / RUNS, pin["files"].get(WORKFLOW)
    if runs.is_file() and want is None:
        yield f"{runs} is held to nothing: {path} doesn't list {WORKFLOW}"
    # A copy that isn't in the repo's root has no workflow beside it.
    elif (
        want
        and (folder.resolve().parent / ".github").is_dir()
        and not (runs.is_file() and digest(runs.read_bytes()) == want)
    ):
        yield f"{runs} is not the pinned one: copy {folder / WORKFLOW} over it"
    collected = rules.rules_of(rules.load(folder), "collect")
    for one in pin["hold"]:
        if one in collected:
            yield f"{path}: {one} collects events, and `hold` is for drops"


def upstream_faults(path: Path, get: Fetch) -> Iterator[str]:
    """Yield what in a pin the other repo doesn't bear out: its commit, and each file there."""
    pin = read_pin(path)
    commit, version = pin["commit"], VERSION.fullmatch(pin["version"])
    assert version  # noqa: S101 # read_pin has matched it.
    tag, ahead = version[1], int(version[2] or 0)
    released = web.tag_commit(pin["from"], tag, get)
    if not ahead and commit != released:
        yield f"{path}: {tag} is {released} in {pin['from']}, and the pin has {commit}"
        return
    if ahead and (
        compare(pin, tag, commit, get) != ("ahead", ahead)
        or not is_on_main(pin, commit, get)
    ):
        yield f"{path}: {commit} is not {ahead} past {tag} on {pin['from']}'s main"
        return
    if apart := sorted(listed(pin, commit, get) ^ pin["files"].keys()):
        for name in apart:
            holder = "the pin" if name in pin["files"] else pin["from"]
            yield f"{path}: only {holder} has {name}"
        return
    for name, body in taken(pin, commit, pin["files"], get).items():
        if digest(body) != pin["files"][name]:
            yield f"{path}: {name} is not the file {pin['from']} has at {commit}"


def raw_url(pin: Pin, commit: str, name: str) -> str:
    """Return where a file of the other repo is read."""
    return f"https://raw.githubusercontent.com/{pin['from']}/{commit}/{quote(name)}"


def taken(pin: Pin, commit: str, names: Iterable[str], get: Fetch) -> dict[str, bytes]:
    """Return each file of the other repo at a commit."""
    names = list(names)
    with ThreadPoolExecutor(READERS) as pool:
        bodies = pool.map(lambda name: get(raw_url(pin, commit, name)), names)
        return dict(zip(names, bodies, strict=True))


def compare(pin: Pin, base: str, head: str, get: Fetch) -> tuple[str, int]:
    """Return how head stands to base in the other repo, and how many commits ahead it is."""
    url = f"https://api.github.com/repos/{pin['from']}/compare/{base}...{head}"
    found = json.loads(get(url))
    return found["status"], found["ahead_by"]


def is_on_main(pin: Pin, commit: str, get: Fetch) -> bool:
    """Return True when the other repo's main holds a commit, which a fork's own isn't on."""
    return compare(pin, commit, "main", get)[0] in ("ahead", "identical")


def target(pin: Pin, commit: str | None, get: Fetch) -> tuple[str, str] | None:
    """Return the version and commit to move to, or None when the pin is there or past it."""
    latest = f"https://api.github.com/repos/{pin['from']}/releases/latest"
    tag = json.loads(get(latest))["tag_name"]
    if not TAG.fullmatch(tag):
        raise ValueError(f"{tag!r} is not a release tag")
    released = web.tag_commit(pin["from"], tag, get)
    if commit is None:
        # A commit taken by hand can be newer than the release.
        if compare(pin, pin["commit"], released, get)[0] in ("behind", "identical"):
            return None
        return tag, released
    if not COMMIT.fullmatch(commit):
        raise ValueError(f"{commit!r} is not a whole commit id")
    if not is_on_main(pin, commit, get):
        raise ValueError(f"{commit} is not on {pin['from']}'s main")
    if compare(pin, pin["commit"], commit, get)[0] == "behind":
        raise ValueError(f"{commit} is older than the pin, which only moves forward")
    if commit == released:
        return tag, commit
    status, ahead = compare(pin, released, commit, get)
    if status != "ahead":
        raise ValueError(f"{commit} is older than {tag}, and a pin only moves forward")
    return f"{tag}+{ahead}", commit


def checked(tree: Path, before: Path) -> str:
    """Return the report of the rules in tree, or raise when they fail the checks beside them."""
    report = tree / "report.md"
    script = tree / "scripts" / "rules.py"
    # Under uv the script gets the packages its own header names, which can differ from this one's.
    uv = os.environ.get("UV")
    run = [uv, "run", "--script"] if uv else [sys.executable]
    env = {key: value for key, value in os.environ.items() if key != "GH_TOKEN"}
    done = subprocess.run(  # noqa: S603
        [*run, script, "--before", before, "--report", report],
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env | {"PYTHONDONTWRITEBYTECODE": "1"},
        timeout=300,
    )
    if done.returncode:
        raise ValueError(f"the new files fail their own checks:\n{done.stderr}")
    return report.read_text(encoding="utf-8")


def write(folder: Path, bodies: Mapping[str, bytes], gone: Iterable[str] = ()) -> None:
    """Write each file and take out the gone ones, or leave all as it was when one fails."""
    for name in [*gone, *bodies]:
        place(folder, name)
    # `.` can't be renamed.
    folder = folder.resolve()
    with tempfile.TemporaryDirectory(dir=folder.parent, prefix=".update-") as made:
        new, old = Path(made, "new"), Path(made, "old")
        shutil.copytree(folder, new, symlinks=True)
        for name in gone:
            (new / name).unlink(missing_ok=True)
            clear(new, (new / name).parent)
        for name, body in bodies.items():
            (new / name).parent.mkdir(parents=True, exist_ok=True)
            # The old one may be read-only.
            (new / name).unlink(missing_ok=True)
            (new / name).write_bytes(body)
        # The two renames are all that touches the copy, and neither takes more of the disk.
        try:
            folder.rename(old)
            new.rename(folder)
        except BaseException:
            if old.exists():
                old.rename(folder)
            raise


def clear(folder: Path, emptied: Path) -> None:
    """Remove each folder inside folder that a file taken out has left empty."""
    while emptied != folder and emptied.is_dir() and not any(emptied.iterdir()):
        emptied.rmdir()
        emptied = emptied.parent


def update(path: Path, commit: str | None, get: Fetch) -> str | None:
    """Move a pin's files, and return what changes as Markdown, or None when nothing does."""
    pin, folder = read_pin(path), path.parent
    found = target(pin, commit, get)
    if found is None:
        return None
    version, sha = found
    names, was = sorted(listed(pin, sha, get)), pin["files"]
    bodies = taken(pin, sha, names, get)
    files = {name: digest(body) for name, body in bodies.items()}
    moved = [f"`{name}`" for name in names if name in was and files[name] != was[name]]
    moved += [f"`{name}`, which is new" for name in names if name not in was]
    gone = sorted(was.keys() - files.keys())
    # An empty hash is a file not copied yet, so its name is wrong.
    if never := [name for name in gone if not was[name]]:
        raise ValueError(f"{pin['from']} has no {', '.join(never)} at {sha}")
    moved += [f"`{name}`, which is gone" for name in gone]
    if not moved:
        return None
    with tempfile.TemporaryDirectory() as made:
        tree = Path(made).resolve()
        write(tree, bodies)
        text = checked(tree, folder.resolve())
        drops = rules.rules_of(rules.load(tree), "noise")
    new = pin | {"version": version, "commit": sha, "files": files}
    bodies[path.name] = (json.dumps(new, indent=2) + "\n").encode()
    write(folder, bodies, gone)
    where = f"https://github.com/{pin['from']}/compare/{pin['commit']}...{sha}"
    parts = [
        f"{pin['from']} {pin['version']} to {version}: {where}",
        text.rstrip(),
        "## Files\n\n" + "\n".join(f"- {one}" for one in moved),
    ]
    if pin["hold"]:
        held = [
            f"- `{one}`{'' if one in drops else ', which is gone'}"
            for one in pin["hold"]
        ]
        parts.append("## Still held back\n\n" + "\n".join(held))
    return "\n\n".join(parts) + "\n"


def main() -> int:
    """Check a pin, or update one."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="hold each copy to its pin")
    check.add_argument("pin", type=Path)
    check.add_argument(
        "--upstream",
        action="store_true",
        help="read the pin's commit and files in the other repo too",
    )
    move = commands.add_parser("update", help="take the newest release")
    move.add_argument("pin", type=Path)
    move.add_argument("--commit", help="a commit on main to take in its place")
    move.add_argument("--report", type=Path, required=True, help="written on a change")
    args = parser.parse_args()
    if args.command == "check":
        found = list(pin_faults(args.pin))
        if args.upstream and not found:
            found = list(upstream_faults(args.pin, fetch))
        print("\n".join(found or ["every copy matches its pin"]))
        return 1 if found else 0
    if not args.report.parent.is_dir():
        parser.error(f"{args.report.parent} is not a folder to write the report in")
    # An update replaces the folder this may be run from.
    report = args.report.resolve()
    text = update(args.pin, args.commit or None, fetch)
    if text is None:
        print(f"{args.pin} has nothing newer to take")
        return 0
    report.write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
