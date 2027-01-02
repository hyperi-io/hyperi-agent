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
in neither list fails, and so does a shared one with another type or default, one nothing takes and
`not_taken` doesn't say why, a retired name in any file git tracks and a word the docs don't use. A
setting this can't read fails too.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

# A compiled module beside the copies would be a file no pin lists.
sys.dont_write_bytecode = True

import yaml  # noqa: E402

import rules  # noqa: E402

SHARED = "rules/settings.json"
SCHEMA = "rules/settings.schema.json"
OWN = "settings-own.json"
PAGE = "docs/endpoint-alignment.md"
# Where another repo says which of its files are copies of this one's.
PIN = "shared/pin.json"
START, END = "<!-- settings: written by scripts/settings.py -->", "<!-- /settings -->"
OSES = {"linux": "Linux", "windows": "Windows", "macos": "macOS"}
# A string, a comment or one other character of PowerShell.
PIECE = re.compile(
    r"""'(?:[^']|'')*'|"(?:[^"`]|`.|"")*"|<\#.*?\#>|\#[^\n]*|.""", re.DOTALL
)
# A PowerShell string with nothing in it to expand.
QUOTED = re.compile(r"""'((?:[^']|'')*)'|"([^"$`]*)\"""")
MANDATORY = re.compile(r"(?i)\bmandatory\b(?!\s*=\s*(?:\$false|0)\b)")
HEREDOC = re.compile(r"""(?ms)<<-?\s*(['"]?)(\w+)\1[^\n]*\n.*?^\s*\2$""")
# One pattern of a shell's case arm, and all of an arm's up to the bracket.
PATTERN = r"""(?:'[^'\n]*'|"[^"\n]*"|[^()\s;|'"])+"""
ARM = re.compile(rf"(?m)(?:^|;;|\bin\b)[ \t]*\(?({PATTERN}(?:\s*\|\s*{PATTERN})*)\s*\)")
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
AGENT = {
    "list": {"array"},
    "switch": {"boolean"},
    "text": {"string"},
    "number": {"integer"},
    "text or mapping": {"string", "object"},
}
DEFAULTS = {
    "list": (list,),
    "switch": (bool,),
    "text": (str,),
    "number": (int,),
    "text or mapping": (str, dict),
}
# A file that says nothing of a default isn't held to one. One this can't read is a fault.
UNSAID, UNREAD = object(), object()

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
    """Yield a role's settings, from its meta/argument_specs.yml.

    Ansible checks what a play gives against that file, and takes the defaults themselves from
    defaults/main.yml, so both are read.
    """
    folder = path.parent.parent
    real = folder / "defaults/main.yml"
    given = yaml.safe_load(real.read_text(encoding="utf-8")) if real.is_file() else None
    if any((folder / "defaults" / name).exists() for name in ("main", "main.yaml")):
        raise ValueError("the defaults belong in defaults/main.yml")
    points = yaml.safe_load(path.read_text(encoding="utf-8"))["argument_specs"]
    asked = {name for point in points.values() for name in point.get("options") or {}}
    if extra := sorted((given or {}).keys() - asked):
        raise ValueError(f"defaults/main.yml sets {extra[0]}, which no option names")
    for point in points.values():
        for shown, option in (point.get("options") or {}).items():
            is_roles = shown.startswith(f"{folder.name}_")
            prefix = f"{folder.name}_" if is_roles else "hyperi_"
            if not shown.startswith(prefix):
                raise ValueError(f"{shown} starts with neither hyperi_ nor the role")
            said = [option["default"]] if "default" in option else []
            said += [given[shown]] if shown in (given or {}) else []
            for default in said or [UNSAID]:
                yield Taken(
                    shown,
                    shown.removeprefix(prefix),
                    is_roles=is_roles,
                    types=ANSIBLE,
                    type=option.get("type", "str"),
                    default=UNREAD if "{{" in str(default) else default,
                    choices=tuple(option.get("choices", ())),
                )


def powershell(path: Path, _: Row) -> Iterator[Taken]:
    """Yield the parameters of a script's own param block."""
    for code, outline in parameters(path.read_text(encoding="utf-8-sig")):
        kind, choices, names, is_asked = "", (), [], False
        while outline.lstrip().startswith("["):
            start = outline.index("[")
            end = closing(outline, start)
            inner = code[start + 1 : end].strip()
            if "(" not in outline[start:end]:
                kind = inner.lower()
            elif inner.lower().startswith("validateset"):
                choices = tuple(strings(inner))
            elif inner.lower().startswith("alias"):
                names += strings(inner)
            else:
                # The outline has no text, which can say mandatory too.
                is_asked = is_asked or bool(MANDATORY.search(outline[start:end]))
            code, outline = code[end + 1 :], outline[end + 1 :]
        found = re.fullmatch(r"\s*\$(\w+)\s*(?:=\s*(.*?))?\s*", code, re.DOTALL)
        if not found:
            raise ValueError(f"no parameter in {code.strip()[:60]!r}")
        name, said = found.groups()
        default = UNSAID if said is None else literal(said)
        if kind == "string" and {one.lower() for one in choices} == {"true", "false"}:
            # `powershell.exe -File` passes text alone, so this is how a script takes a switch.
            kind, choices = "bool", ()
            default = {"true": True, "false": False}.get(str(default).lower(), default)
        if kind in ("switch", "bool") and default is UNSAID and not is_asked:
            default = False
        for one in (name, *names):
            if "_" in one:
                raise ValueError(f"-{one} has an underscore")
            yield Taken(
                f"-{one}",
                re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", one).lower(),
                types=POWERSHELL,
                type=kind,
                default=default,
                choices=choices,
            )


def parameters(text: str) -> Iterator[tuple[str, str]]:
    """Yield each parameter of a script's own param block, and its outline with no strings."""
    pieces = [one for one in PIECE.findall(text) if not one.startswith(("#", "<#"))]
    code = "".join(pieces)
    outline = "".join(one if len(one) == 1 else "_" * len(one) for one in pieces)
    # The script's own block comes before any brace, and a function's after one.
    block = re.match(r"(?i)[^{]*?\bparam\s*\(", outline)
    if not block:
        return
    start, depth = block.end(), 0
    for at in range(start, closing(outline, start - 1) + 1):
        depth += (outline[at] in "([{") - (outline[at] in ")]}")
        if depth < 0 or (depth == 0 and outline[at] == ","):
            if code[start:at].strip():
                yield code[start:at], outline[start:at]
            start = at + 1


def closing(outline: str, start: int) -> int:
    """Return where the bracket at `start` closes."""
    depth = 0
    for at in range(start, len(outline)):
        depth += (outline[at] in "([{") - (outline[at] in ")]}")
        if depth == 0:
            return at
    raise ValueError("a bracket in the param block never closes")


def strings(code: str) -> list[str]:
    """Return the plain strings in some PowerShell."""
    return [one.replace("''", "'") or two for one, two in QUOTED.findall(code)]


def literal(said: str) -> Any:
    """Return what a PowerShell literal stands for, or UNREAD for any other expression."""
    if said.lower() in ("$true", "$false"):
        return said.lower() == "$true"
    if re.fullmatch(r"-?\d+", said):
        return int(said)
    if QUOTED.fullmatch(said):
        return strings(said)[0]
    many = re.fullmatch(r"@\((.*)\)", said, re.DOTALL)
    if many and not QUOTED.sub("", many[1]).strip(", \n\t"):
        return strings(many[1])
    return UNREAD


def shell_flags(path: Path, _: Row) -> Iterator[Taken]:
    """Yield the long flags of a script's case statements."""
    text = HEREDOC.sub("", path.read_text(encoding="utf-8"))
    text = re.sub(r"(?m)^\s*#.*$", "", text).replace("\\\n", " ")
    if left := re.search(r"""(?m)^\s*\(?['"]?--[a-z0-9].*\)""", ARM.sub("", text)):
        raise ValueError(f"no case arm in {left[0].strip()[:60]!r}")
    for arm in ARM.findall(text):
        # One quoted pattern can hold two flags.
        for word in re.sub(r"""['"|]""", " ", arm.replace('"=', "=")).split():
            if not word.startswith("--") or word in ("--", "--*"):
                continue
            flag = re.fullmatch(r"--([a-z0-9][a-z0-9-]*)(?:=\*)?", word)
            if not flag:
                raise ValueError(f"no flag in {word!r}")
            yield Taken(f"--{flag[1]}", flag[1].replace("-", "_"))


def shell_list(path: Path, surface: Row) -> Iterator[Taken]:
    """Yield the names a shell variable lists."""
    text, name = path.read_text(encoding="utf-8"), re.escape(surface["variable"])
    found = re.findall(rf'(?m)^{name}="([^"]*)"(?=[\s;]|\Z)', text)
    if len(found) != 1 or len(re.findall(rf"(?<![\w-]){name}\+?=", text)) != 1:
        raise ValueError(f"{surface['variable']} isn't set once, to a quoted list")
    for one in found[0].replace("\\\n", " ").split():
        yield Taken(one, one)


READERS: dict[str, Callable[[Path, Row], Iterator[Taken]]] = {
    "argument-specs": argument_specs,
    "powershell": powershell,
    "shell-flags": shell_flags,
    "shell-list": shell_list,
}


def form_faults(name: str, file: Any, schema: Any, part: str) -> list[str]:
    """Return what a file breaks of its own part of the schema."""
    own = {"$ref": f"#/$defs/{part}", "$defs": schema["$defs"]}
    return rules.schema_faults(name, file, own)


def list_faults(shared: Row, own: Row) -> Iterator[str]:
    """Yield what is wrong with the two lists themselves."""
    names = [row["name"] for row in shared["settings"]]
    for one in rules.twice([*names, *(row["name"] for row in own["own"])]):
        yield f"{one}: two settings have this name"
    missed = [row["name"] for row in own.get("not_taken", ())]
    for one in rules.twice(missed):
        yield f"{one}: {OWN} has it twice in not_taken"
    for one in sorted(set(missed) - set(names)):
        yield f"{one}: {OWN} has it in not_taken, and it's no shared setting"
    for row in shared["settings"]:
        if type(row["default"]) not in DEFAULTS[row["type"]]:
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
    default, wanted = one.default, json.dumps(row["default"])
    # Only a script takes a list as one string.
    if row["type"] == "list" and one.types is POWERSHELL and isinstance(default, str):
        default = [part.strip() for part in default.split(",") if part.strip()]
    if one.type not in one.types[row["type"]]:
        kind = f"is a {one.type}" if one.type else "has no type"
        yield f"{where}: {one.shown} {kind}, and it's a {row['type']}"
    elif default is UNREAD:
        yield f"{where}: {one.shown} has a default this can't read, and it's {wanted}"
    # As text, since Python takes 1 for True.
    elif default is not UNSAID and (said := json.dumps(default, default=str)) != wanted:
        yield f"{where}: {one.shown} defaults to {said}, and it's {wanted}"
    elif set(one.choices) - set(row.get("choices", ())):
        yield f"{where}: {one.shown} takes a choice {SHARED} doesn't have"


def agent_faults(where: str, schema: Row, shared: Row, own: Row) -> Iterator[str]:
    """Yield each key of hyperi-agent's config in no list, and each shared one that differs."""

    def inside(node: Row) -> Row:
        while "$ref" in node:
            node = schema["$defs"][node["$ref"].rpartition("/")[2]]
        return node

    def types(node: Row) -> set[str]:
        node = inside(node)
        said = node.get("type", [])
        found = {said} if isinstance(said, str) else set(said)
        return found.union(*map(types, node.get("anyOf", ()))) - {"null"}

    rows = [row for row in shared["settings"] if "agent" in row]
    known = {row["agent"] for row in rows} | {row["name"] for row in own["own"]}
    left = [(key, node) for key, node in schema["properties"].items()]
    while left:
        at, node = left.pop(0)
        if at in known:
            continue
        # A section with a shared setting in it is read a level further down.
        if any(one.startswith(f"{at}.") for one in known):
            parts = inside(node).get("properties", {}).items()
            left += [(f"{at}.{key}", part) for key, part in parts]
        else:
            yield f"{where}: {at} is in neither {SHARED} nor {OWN}"
    for row in rows:
        node: Row | None = schema
        for part in row["agent"].split("."):
            node = inside(node).get("properties", {}).get(part) if node else None
        if node is None:
            yield f"{where}: it has no {row['agent']}"
        elif json.dumps(node.get("default")) != json.dumps(row["default"]):
            yield f"{where}: {row['agent']} has another default than {row['name']}"
        elif types(node) != AGENT[row["type"]]:
            yield f"{where}: {row['agent']} is not a {row['type']}"


def tracked(repo: Path, own: Row) -> list[str]:
    """Return the files git tracks, less the history, the list here and the copies a pin holds."""
    # A git hook sets GIT_DIR and the like, which win over -C.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    done = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],  # noqa: S607
        check=True, stdout=subprocess.PIPE, env=env,
    )  # fmt: skip
    skipped = {*own["history"], SHARED, PAGE}
    if (repo / PIN).is_file():
        pin = rules.parse((repo / PIN).read_text(encoding="utf-8"))
        copies = [*pin["files"], *pin.get("folders", ())]
        skipped |= {str(PurePosixPath(PIN).parent / one) for one in copies}
    return [
        name
        for name in map(os.fsdecode, done.stdout.split(b"\0"))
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
    dotted = [name for name in now if re.fullmatch(r"\w+(\.\w+)+", name)]
    # A longer dotted name can end in one of these, and a template has a variable after a dot.
    keys, others = finder(dotted, r"[\w.-]"), finder(now.keys() - set(dotted))
    # One word or more, as `CNSA checks` is as wrong as `CNSA check`.
    other = finder(words, plural="s?", flags=re.IGNORECASE | re.ASCII)
    for name in names:
        text = read_text(repo / name)
        for number, line in enumerate(text.splitlines(), 1):
            for found in (*keys.findall(line), *others.findall(line)):
                yield f"{name}:{number}: {found}: {now[found]}"
            for found in other.findall(line) if name.endswith(".md") else ():
                yield f"{name}:{number}: {found}: {words[found.lower()]}"
        if name.endswith((".yml", ".yaml", ".json")):
            likely = [one for one in dotted if all(p in text for p in one.split("."))]
            for found in nested(text, likely, is_json=name.endswith(".json")):
                yield f"{name}: {found}: {now[found]}"


def read_text(path: Path) -> str:
    """Return a file's text, and none for a link or a binary."""
    if path.is_symlink() or not path.is_file():
        return ""
    body = path.read_bytes()
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        return body.decode("utf-16", "replace")
    return "" if b"\0" in body else body.decode("utf-8", "replace")


class Loader(yaml.SafeLoader):
    """Reads YAML with tags of its own, such as Ansible's `!vault`, for the names in it."""


def untagged(loader: Loader, _: str, node: yaml.Node) -> Any:
    """Return the value under a tag."""
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return node.value


Loader.add_multi_constructor("!", untagged)


def nested(text: str, names: list[str], *, is_json: bool) -> Iterator[str]:
    """Yield each dotted name that a YAML or JSON file has as one mapping in another."""
    if not names:
        return
    try:
        left = [json.loads(text)] if is_json else list(yaml.load_all(text, Loader))  # noqa: S506
    except (ValueError, yaml.YAMLError, RecursionError):
        # A template or a file nested too deep, which only the search by line can read.
        return
    # A YAML alias can stand for what it is inside of.
    seen: set[int] = set()
    while left:
        node = left.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, list):
            left += node
        elif isinstance(node, dict):
            left += node.values()
            yield from (name for name in names if has(node, name.split(".")))


def has(node: Any, parts: list[str]) -> bool:
    """Return True when a mapping has each part inside the one before."""
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return True


def finder(
    names: Iterable[str],
    before: str = r"[\w-]",
    plural: str = "",
    flags: re.RegexFlag = re.NOFLAG,
) -> re.Pattern[str]:
    """Return what finds any of the names standing by itself."""
    every = "|".join(map(re.escape, sorted(names, key=len, reverse=True)))
    return re.compile(rf"(?<!{before})({every or '(?!)'}){plural}(?![\w-])", flags)


def faults(repo: Path, own: Row, files: rules.Files) -> list[str]:
    """Return what is wrong with a repo's settings."""
    shared, schema = files[SHARED], files[SCHEMA]
    form = [
        *form_faults(SHARED, shared, schema, "shared"),
        *form_faults(OWN, own, schema, "own"),
    ]
    if form or (form := list(list_faults(shared, own))):
        return form
    found, taken = [], set[str]()
    for surface in own["surfaces"]:
        paths = sorted(repo.glob(surface["path"]))
        if not paths:
            found.append(f"{OWN}: {surface['path']} is not there")
        for path in paths:
            where = path.relative_to(repo).as_posix()
            try:
                more, names = file_faults(where, path, surface, shared, own)
                found += more
                taken |= names
            except (
                AttributeError, KeyError, OSError, TypeError, ValueError
            ) as error:  # fmt: skip
                found.append(f"{where}: can't be read: {error!r}")
            except yaml.YAMLError as error:
                found.append(f"{where}: can't be read: {error}")
    # With a file unread nobody knows what it takes.
    found = found or list(missing(taken, shared, own))
    # A role can take one setting at two entry points.
    return [*dict.fromkeys(found), *text_faults(repo, tracked(repo, own), shared)]


def missing(taken: set[str], shared: Row, own: Row) -> Iterator[str]:
    """Yield each shared setting no file takes, and each said not to be that one does."""
    given = {row["name"] for row in own.get("not_taken", ())}
    for row in shared["settings"]:
        name = row["name"]
        is_here = not set(own.get("os", OSES)).isdisjoint(row.get("os", OSES))
        if name in given and (name in taken or not is_here):
            why = "a file takes it" if name in taken else "it's for another OS"
            yield f"{OWN}: {name} is in not_taken, and {why}"
        elif is_here and name not in taken | given:
            yield f"{OWN}: nothing takes {name}, and not_taken doesn't say why"


def file_faults(
    where: str, path: Path, surface: Row, shared: Row, own: Row
) -> tuple[list[str], set[str]]:
    """Return what is wrong with the settings of one file, and the names it takes."""
    if surface["kind"] == "agent-schema":
        config = json.loads(path.read_text(encoding="utf-8"))
        names = {row["name"] for row in shared["settings"] if "agent" in row}
        return list(agent_faults(where, config, shared, own)), names
    taken = list(READERS[surface["kind"]](path, surface))
    if not taken:
        return [f"{where}: it takes no setting this can read"], set()
    found = [f for one in taken for f in taken_faults(where, one, shared, own)]
    return found, {one.name for one in taken}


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
    repo = args.own.resolve().parent
    found = faults(repo, own, files)
    for one in found:
        print(one, file=sys.stderr)
    if found:
        return 1
    print(f"{len(files[SHARED]['settings'])} settings")
    if repo != rules.ROOT:
        # Its copy of the page is held by its pin.
        return 0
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
