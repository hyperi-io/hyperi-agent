# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0", "jsonschema==4.26.0", "pyyaml==6.0.5"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_settings.py
# Purpose:   Tests the check on settings, and that the docs' YAML examples are configs the agent takes
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_settings.py
"""Tests for scripts/settings.py."""

import copy
import json
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import settings
import yaml

import rules

FILES = rules.load(rules.ROOT)
CONFIG = json.loads(
    (rules.ROOT / "schema/agent-config.schema.json").read_text(encoding="utf-8")
)
OWN = [{"name": "spool_max_mb", "why": "a test"}]
SPEC = "roles/hyperi_test/meta/argument_specs.yml"
SPECS = {"kind": "argument-specs", "path": "roles/*/meta/argument_specs.yml"}
PS1 = {"kind": "powershell", "path": "set.ps1"}


def told(
    repo: Path, files: dict[str, str], surface: dict[str, str] | None, **own: object
) -> list[str]:
    """Return the faults of a repo with these files."""
    for name, text in {"keep.sh": "", **files}.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    for args in (["init", "-q"], ["add", "."]):
        subprocess.run(["git", "-C", str(repo), *args], check=True)  # noqa: S607
    flag = {"kind": "shell-list", "path": "names.sh", "variable": "SETTINGS"}
    (repo / "names.sh").write_text('SETTINGS="profiles"\n', encoding="utf-8")
    every = {"format": 1, "surfaces": [surface or flag], "own": OWN, "history": []}
    return settings.faults(repo, {**every, **own}, FILES)


def spec(name: str, **option: object) -> dict[str, str]:
    """Return a role that takes one setting."""
    main = {"options": {name: option}}
    return {SPEC: yaml.safe_dump({"argument_specs": {"main": main}})}


def param(text: str) -> dict[str, str]:
    """Return a script with one parameter, and a function's own after it."""
    block = f"param(\n    # $Old was here.\n    {text}\n)\n"
    return {"set.ps1": f"{block}function Get-It {{ param([string]$Level) }}\n"}


@pytest.mark.parametrize(
    ("files", "surface", "said"),
    [
        (spec("hyperi_leave_out", type="raw", default=[]), SPECS, None),
        (spec("hyperi_test_profiles", type="raw", default=[]), SPECS, None),
        (spec("hyperi_test_spool_max_mb", type="int", default=9), SPECS, None),
        (spec("hyperi_test_level"), SPECS, "hyperi_test_level is in neither"),
        (spec("hyperi_test_leave_out", type="raw"), SPECS, "is hyperi_leave_out in"),
        (spec("hyperi_state"), SPECS, "is <role>_state in"),
        (spec("hyperi_attack_labels"), SPECS, "is a str, and it's a switch"),
        (spec("hyperi_forward", type="bool", default=False), SPECS, "defaults to fals"),
        (
            spec("hyperi_test_state", default="present", choices=["present", "gone"]),
            SPECS,
            "takes a choice",
        ),
        ({}, SPECS, "is not there"),
        (param("[string[]]$LeaveOut = @()"), PS1, None),
        (param("[int]$SpoolMaxMB = 9"), PS1, None),
        (
            param(
                "[Parameter(Mandatory)]\n    [ValidateSet('true', 'false')]\n"
                "    [string]$AttackLabels = 'false'"
            ),
            PS1,
            None,
        ),
        (
            param("[ValidateSet('on', 'off')][string]$AttackLabels"),
            PS1,
            "-AttackLabels is a string, and it's a switch",
        ),
        (param("[string]$TlsCheckProfile = 'cnsa'"), PS1, 'defaults to "cnsa"'),
        (param("[switch]$Purge,\n    [string]$DnsTier"), PS1, "-DnsTier is in neither"),
        (param(""), PS1, "takes no setting"),
        (
            {"in.sh": "case $1 in\n--uninstall) x ;;\n--profiles=* | -p) y ;;\nesac\n"},
            {"kind": "shell-flags", "path": "in.sh"},
            None,
        ),
        (
            {"in.sh": "case $1 in\n--level) x ;;\nesac\n"},
            {"kind": "shell-flags", "path": "in.sh"},
            "--level is in neither",
        ),
        (
            {"in.sh": 'KEYS="profiles \\\nleave_out level"\n'},
            {"kind": "shell-list", "path": "in.sh", "variable": "KEYS"},
            "in.sh: level is in neither",
        ),
    ],
)
def test_a_setting_has_its_shared_name_type_and_default(
    tmp_path: Path, files: dict[str, str], surface: dict[str, str], said: str | None
) -> None:
    """Each kind of file is read, and one fault is told for each setting that's wrong."""
    found = told(tmp_path, files, surface)
    if said is None:
        assert found == []
    else:
        assert len(found) == 1 and said in found[0], found


def test_a_setting_is_only_where_its_os_has_it(tmp_path: Path) -> None:
    """Linux has no noise filter, as auditd can't leave noise out."""
    files = spec("hyperi_noise_filter", type="bool", default=True)
    assert told(tmp_path, files, SPECS, os=["windows"]) == []
    (found,) = told(tmp_path, files, SPECS, os=["linux"])
    assert "is not for linux" in found


@pytest.mark.parametrize(
    ("name", "line", "said"),
    [
        ("a.yml", "x: hyperi_tls_check", "it's `tls-check` in `profiles` now"),
        ("a.yml", "x: hyperi_tls_check_profile", None),
        ("a.yml", "x: my.collection.level", None),
        ("a.md", "Set `collection.level`.", "it's `profiles` now"),
        ("a.md", "Our tls compliance", 'say "TLS check"'),
        ("a.py", "# TLS compliance", None),
        ("old/a.yml", "x: hyperi_tls_check", None),
        ("a.bin", "\0 hyperi_tls_check", None),
    ],
)
def test_an_old_name_or_word_is_told(
    tmp_path: Path, name: str, line: str, said: str | None
) -> None:
    """A retired name counts in any file but the history, and a word in the docs alone."""
    found = told(tmp_path, {name: f"\n{line}\n"}, None, history=["old"])
    assert found == [] if said is None else (len(found) == 1 and said in found[0])
    assert said is None or found[0].startswith(f"{name}:2: ")


@pytest.mark.parametrize(
    ("edit", "said"),
    [
        ({"agent": "leave.out"}, "it has no leave.out"),
        ({"agent": "attack_labels"}, "another default than leave_out"),
        ({"agent": "leave_out", "type": "text", "default": []}, "not a text"),
        ({"default": "x"}, "its default is not a list"),
        ({"name": "profiles"}, "two settings have this name"),
        ({"type": "words"}, "is not one of"),
        ({"extra": 1}, "extra"),
    ],
)
def test_a_wrong_shared_list_is_told(edit: dict[str, object], said: str) -> None:
    """The list is held to its form, to itself and to the agent's config."""
    files = copy.deepcopy(FILES)
    rows = files[settings.SHARED]["settings"]
    next(row for row in rows if row["name"] == "leave_out").update(edit)
    own = rules.parse((rules.ROOT / settings.OWN).read_text(encoding="utf-8"))
    found = settings.faults(rules.ROOT, own, files)
    assert any(said in one for one in found), found


def test_the_page_has_the_tables() -> None:
    """The tables go between the marks alone, and a page without them is an error."""
    marks = f"{settings.START}\nold\n{settings.END}"
    page = settings.filled(f"before\n{marks}\nafter\n", FILES[settings.SHARED])
    assert page.startswith("before\n") and page.endswith("\nafter\n")
    assert "| `leave_out` | `[]` |" in page and "old" not in page
    with pytest.raises(ValueError, match="no <!--"):
        settings.filled("no marks", FILES[settings.SHARED])


def examples() -> Iterator[Any]:
    """Yield each YAML block of the docs that sets something at the config's top level."""
    for page in [rules.ROOT / "README.md", *sorted(rules.ROOT.glob("docs/*.md"))]:
        text = page.read_text(encoding="utf-8")
        for block in re.finditer(r"(?ms)^```yaml\n(.*?)^```", text):
            value = yaml.safe_load(block[1])
            if isinstance(value, dict) and value.keys() & CONFIG["properties"].keys():
                line = text.count("\n", 0, block.start()) + 1
                yield pytest.param(value, id=f"{page.name}:{line}")


@pytest.mark.parametrize("example", list(examples()))
def test_a_yaml_example_names_settings_the_agent_has(example: dict[str, Any]) -> None:
    """An example leaves required settings out, so its names alone are checked."""
    assert list(unknown(example, CONFIG, "")) == []


def unknown(value: Any, node: dict[str, Any], at: str) -> Iterator[str]:
    """Yield each name in an example that the schema doesn't have there."""
    nodes = list(options(node))
    if isinstance(value, list):
        inner = [one["items"] for one in nodes if "items" in one]
        for each in value if inner else ():
            yield from unknown(each, {"anyOf": inner}, at)
        return
    if not isinstance(value, dict):
        return
    known: dict[str, list[dict[str, Any]]] = {}
    for one in nodes:
        for name, child in one.get("properties", {}).items():
            known.setdefault(name, []).append(child)
    is_open = any(one.get("additionalProperties") not in (None, False) for one in nodes)
    for name, child in value.items():
        if name in known:
            yield from unknown(child, {"anyOf": known[name]}, f"{at}.{name}")
        elif known and not is_open:
            yield f"{at}.{name}"


def options(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield a schema node and every one it can stand for."""
    while "$ref" in node:
        node = CONFIG["$defs"][node["$ref"].rpartition("/")[2]]
    yield node
    for key in ("anyOf", "oneOf", "allOf"):
        for one in node.get(key, ()):
            yield from options(one)


if __name__ == "__main__":
    sys.exit(pytest.main(["-q", __file__]))
