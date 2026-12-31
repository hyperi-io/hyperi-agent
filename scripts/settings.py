# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0", "pyyaml==6.0.5"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/settings.py
# Purpose:   Checks that a repo's settings have the shared names, types and defaults
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/settings.py [--check] [REPO/settings-own.json]
# --check writes nothing and exits 1 when the settings page differs from the files.
"""Check a repo's settings against rules/settings.json.

A repo's settings-own.json lists the files that take settings, and the settings only it has. A name
in neither list fails, and so does a shared one with another type or default, a retired name in any
file git tracks and a word the docs don't use.
"""

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema
import yaml

import rules

SHARED = "rules/settings.json"
SCHEMA = "rules/settings.schema.json"
OWN = "settings-own.json"
PAGE = "docs/endpoint-alignment.md"
START, END = "<!-- settings: written by scripts/settings.py -->", "<!-- /settings -->"
OSES = {"linux": "Linux", "windows": "Windows", "macos": "macOS"}
# A param block's parameter: what is in front of it, its type, its name and a plain default.
PARAMETER = re.compile(
    r"(?P<before>(?:\[[A-Za-z]+\((?:'[^']*'|[^()'])*\)\]\s*)*)"
    r"\[(?P<type>[A-Za-z.]+(?:\[\])?)\]\s*\$(?P<name>\w+)"
    r"(?:\s*=\s*(?P<default>'[^']*'|\d+|\$true|\$false|@\(\)))?"
)
CHOICES = re.compile(r"ValidateSet\(([^)]*)\)")
FLAG = re.compile(
    r"^\s*(?:-\w \| )?--([a-z][a-z-]*)(?:=\*)?(?: \| -\w)?\)", re.MULTILINE
)
# How each kind of file says a shared type.
ANSIBLE = {
    "list": {"list", "raw"},
    "switch": {"bool"},
    "text": {"str", "path"},
    "number": {"int"},
    "text or mapping": {"raw"},
}
POWERSHELL = {
    "list": {"string", "string[]"},
    "switch": {"switch", "bool"},
    "text": {"string"},
    "number": {"int"},
    "text or mapping": {"string"},
}
SCHEMA_TYPES = {"list": "array", "switch": "boolean", "number": "integer"}
# A file that says nothing of a default isn't held to one.
UNSAID = object()

type Row = dict[str, Any]


@dataclass(frozen=True, slots=True)
class Taken:
    """A setting as one file takes it."""

    shown: str
    name: str
    # Set for one Ansible role alone.
    is_roles: bool = False
    # None where the file has names alone.
    types: Mapping[str, set[str]] | None = None
    type: str = ""
    default: Any = field(default=UNSAID, compare=False)
    choices: tuple[str, ...] = ()


def argument_specs(path: Path, _: Row) -> Iterator[Taken]:
    """Yield a role's settings, from its meta/argument_specs.yml."""
    role = path.parent.parent.name
    main = yaml.safe_load(path.read_text(encoding="utf-8"))["argument_specs"]["main"]
    for shown, option in main["options"].items():
        prefix = f"{role}_" if shown.startswith(f"{role}_") else "hyperi_"
        yield Taken(
            shown,
            shown.removeprefix(prefix),
            is_roles=prefix != "hyperi_",
            types=ANSIBLE,
            type=option.get("type", "str"),
            default=option.get("default", UNSAID),
            choices=tuple(option.get("choices", ())),
        )


def powershell(path: Path, _: Row) -> Iterator[Taken]:
    """Yield the parameters of a script's own param block."""
    text = re.sub(r"(?m)^\s*#.*$", "", path.read_text(encoding="utf-8-sig"))
    block = re.search(r"(?ms)^param\s*\((.*?)^\)", text)
    for one in PARAMETER.finditer(block[1] if block else ""):
        sets = CHOICES.search(one["before"])
        choices = tuple(re.findall(r"'([^']*)'", sets[1])) if sets else ()
        kind, default = one["type"].lower(), one["default"]
        if choices == ("true", "false"):
            # `powershell.exe -File` passes text alone, so this is how a script takes a switch.
            kind, choices = "bool", ()
        yield Taken(
            f"-{one['name']}",
            re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", one["name"]).lower(),
            types=POWERSHELL,
            type=kind,
            default=UNSAID if default is None else plain(default, kind),
            choices=choices,
        )


def plain(default: str, kind: str) -> Any:
    """Return what a PowerShell literal stands for."""
    if default == "@()":
        return []
    word = default.strip("'").removeprefix("$")
    if kind == "bool":
        return word == "true"
    return int(word) if kind == "int" else word


def shell_flags(path: Path, _: Row) -> Iterator[Taken]:
    """Yield the long flags of a script's case statement."""
    for flag in FLAG.findall(path.read_text(encoding="utf-8")):
        yield Taken(f"--{flag}", flag.replace("-", "_"))


def shell_list(path: Path, surface: Row) -> Iterator[Taken]:
    """Yield the names a shell variable lists."""
    text = path.read_text(encoding="utf-8")
    found = re.search(rf'(?ms)^{re.escape(surface["variable"])}="([^"]*)"', text)
    if not found:
        raise ValueError(f"{path}: no {surface['variable']} is set")
    for name in found[1].replace("\\\n", " ").split():
        yield Taken(name, name)


READERS: dict[str, Callable[[Path, Row], Iterator[Taken]]] = {
    "argument-specs": argument_specs,
    "powershell": powershell,
    "shell-flags": shell_flags,
    "shell-list": shell_list,
}


def form_faults(name: str, file: Any, schema: Any, part: str) -> Iterator[str]:
    """Yield what a file breaks of its own part of the schema."""
    own = {"$ref": f"#/$defs/{part}", "$defs": schema["$defs"]}
    for error in rules.Validator(own).iter_errors(file):
        cause = jsonschema.exceptions.best_match([error]) or error
        at = "/".join(map(str, error.absolute_path))
        yield f"{name}: {at}: {cause.message[:300]}"


def list_faults(shared: Row, own: Row) -> Iterator[str]:
    """Yield what is wrong with the two lists themselves."""
    names = [row["name"] for row in shared["settings"]]
    for one in rules.twice([*names, *(row["name"] for row in own["own"])]):
        yield f"{one}: two settings have this name"
    for row in shared["settings"]:
        fits = {"list": list, "switch": bool, "number": int}.get(row["type"], str)
        if type(row["default"]) is not fits:
            yield f"{row['name']}: its default is not a {row['type']}"
        elif row.get("choices", [row["default"]]).count(row["default"]) != 1:
            yield f"{row['name']}: its default is not one of its choices"


def taken_faults(where: str, one: Taken, shared: Row, own: Row) -> Iterator[str]:
    """Yield what is wrong with a setting as a file takes it."""
    row = next((r for r in shared["settings"] if r["name"] == one.name), None)
    if row is None:
        if one.name not in {r["name"] for r in own["own"]}:
            yield f"{where}: {one.shown} is in neither {SHARED} nor {OWN}"
        return
    if one.types is ANSIBLE and one.is_roles != (row.get("ansible") == "role"):
        front = "<role>" if row.get("ansible") == "role" else "hyperi"
        yield f"{where}: {one.shown} is {front}_{one.name} in every repo"
    has, needs = set(own.get("os", OSES)), set(row.get("os", OSES))
    if not has & needs:
        yield f"{where}: {one.shown} is not for {' or '.join(sorted(has))}"
    if one.types is None:
        return
    if one.type not in one.types[row["type"]]:
        yield f"{where}: {one.shown} is a {one.type}, and it's a {row['type']}"
    elif one.default is not UNSAID and one.default != row["default"]:
        yield (
            f"{where}: {one.shown} defaults to {json.dumps(one.default)}, "
            f"and it's {json.dumps(row['default'])}"
        )
    elif set(one.choices) - set(row.get("choices", ())):
        yield f"{where}: {one.shown} takes a choice {SHARED} doesn't have"


def agent_faults(where: str, schema: Row, shared: Row) -> Iterator[str]:
    """Yield each shared setting hyperi-agent's config has in another way."""

    def inside(node: Row) -> Row:
        while "$ref" in node:
            node = schema["$defs"][node["$ref"].rpartition("/")[2]]
        return node

    for row in shared["settings"]:
        if "agent" not in row:
            continue
        node: Row | None = schema
        for part in row["agent"].split("."):
            node = inside(node).get("properties", {}).get(part) if node else None
        if node is None:
            yield f"{where}: it has no {row['agent']}"
        elif node.get("default") != row["default"]:
            yield f"{where}: {row['agent']} has another default than {row['name']}"
        elif node.get("type") != (wanted := SCHEMA_TYPES.get(row["type"])) and wanted:
            yield f"{where}: {row['agent']} is not a {row['type']}"


def tracked(repo: Path, own: Row) -> list[str]:
    """Return the text files git tracks, less the history and another repo's copies."""
    done = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],  # noqa: S607
        check=True, capture_output=True, encoding="utf-8",
    )  # fmt: skip
    skipped = {*own["history"], OWN, SHARED, PAGE}
    if repo in rules.ROOT.parents:
        skipped.add(rules.ROOT.relative_to(repo).as_posix())
    return [
        name
        for name in done.stdout.split("\0")
        if name and not any(PurePosixPath(name).is_relative_to(s) for s in skipped)
    ]


def text_faults(repo: Path, names: Iterable[str], shared: Row) -> Iterator[str]:
    """Yield each line with a retired name, and each docs line with another word for a thing."""
    now = {row["name"]: f"it's {row['now']} now" for row in shared["retired"]}
    words = {
        word.lower(): f'say "{row["say"]}"'
        for row in shared["words"]
        for word in row["not"]
    }
    old = finder(now)
    other = finder(words, re.IGNORECASE)
    for name in names:
        path = repo / name
        if path.is_symlink() or not path.is_file():
            continue
        body = path.read_bytes()
        if b"\0" in body:
            continue
        for number, line in enumerate(body.decode("utf-8", "replace").splitlines(), 1):
            for found in old.findall(line):
                yield f"{name}:{number}: {found}: {now[found]}"
            for found in other.findall(line) if name.endswith(".md") else ():
                yield f"{name}:{number}: {found}: {words[found.lower()]}"


def finder(names: Iterable[str], flags: re.RegexFlag = re.NOFLAG) -> re.Pattern[str]:
    """Return what finds any of the names standing by itself."""
    every = "|".join(map(re.escape, sorted(names, key=len, reverse=True)))
    return re.compile(rf"(?<![\w.-])(?:{every or '(?!)'})(?![\w-])", flags)


def faults(repo: Path, own: Row, files: rules.Files) -> list[str]:
    """Return what is wrong with a repo's settings."""
    shared, schema = files[SHARED], files[SCHEMA]
    form = [
        *form_faults(SHARED, shared, schema, "shared"),
        *form_faults(OWN, own, schema, "own"),
    ]
    if form or (form := list(list_faults(shared, own))):
        return form
    found = []
    for surface in own["surfaces"]:
        paths = sorted(repo.glob(surface["path"]))
        if not paths:
            found.append(f"{OWN}: {surface['path']} is not there")
        for path in paths:
            where = path.relative_to(repo).as_posix()
            if surface["kind"] == "agent-schema":
                config = json.loads(path.read_text(encoding="utf-8"))
                found += agent_faults(where, config, shared)
                continue
            taken = list(READERS[surface["kind"]](path, surface))
            if not taken:
                found.append(f"{where}: it takes no setting this can read")
            for one in taken:
                found += taken_faults(where, one, shared, own)
    return [*found, *text_faults(repo, tracked(repo, own), shared)]


def table(shared: Row) -> str:
    """Return the settings and words as the page has them."""
    lines = [
        START,
        "<details>",
        "<summary>Every shared setting</summary>",
        "",
        "| Setting | Default | What it does | OS |",
        "|---|---|---|---|",
    ]
    for row in shared["settings"]:
        default = row["default"]
        said = f"`{default if isinstance(default, str) else json.dumps(default)}`"
        oses = ", ".join(OSES[one] for one in row["os"]) if "os" in row else "all"
        lines.append(
            f"| `{row['name']}` | {said if default != '' else 'empty'} | {row['what']} | {oses} |"
        )
    lines += ["", "</details>", "", "| Say | Not |", "|---|---|"]
    lines += [f"| {row['say']} | {', '.join(row['not'])} |" for row in shared["words"]]
    return "\n".join([*lines, "", END])


def filled(page: str, shared: Row) -> str:
    """Return the page with the tables put in, or raise where it has no place for them."""
    before, start, rest = page.partition(START)
    _, end, after = rest.partition(END)
    if not start or not end:
        raise ValueError(f"{PAGE}: no {START} and {END}")
    return before + table(shared) + after


def main() -> int:
    """Check a repo's settings, and write the page or say it differs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("own", nargs="?", type=Path, default=rules.ROOT / OWN)
    args = parser.parse_args()
    files = rules.load(rules.ROOT)
    own = rules.parse(args.own.read_text(encoding="utf-8"))
    found = faults(args.own.resolve().parent, own, files)
    for one in found:
        print(one, file=sys.stderr)
    if found:
        return 1
    print(f"{len(files[SHARED]['settings'])} settings")
    path = rules.ROOT / PAGE
    text = path.read_text(encoding="utf-8")
    if (new := filled(text, files[SHARED])) == text:
        return 0
    if args.check:
        print(f"{PAGE}: differs from {SHARED}", file=sys.stderr)
        return 1
    path.write_text(new, encoding="utf-8", newline="\n")
    print(f"{PAGE}: written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
