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
import os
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
SH = {"kind": "shell-flags", "path": "in.sh"}
LIST = {"kind": "shell-list", "path": "in.sh", "variable": "KEYS"}
# Joined here, as this file is held to the names too.
VARIABLE, KEY = "_".join(("hyperi_tls", "check")), ".".join(("collection", "level"))


def told(
    repo: Path, files: dict[str, str], surface: dict[str, str] | None, **own: object
) -> list[str]:
    """Return the faults of a repo with these files."""
    for name, text in {"keep.sh": "", **files}.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8")
    # A git hook sets GIT_DIR and the like, which win over -C.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    for args in (["init", "-q"], ["add", "."]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=env)  # noqa: S607
    flag = {"kind": "shell-list", "path": "names.sh", "variable": "SETTINGS"}
    (repo / "names.sh").write_text('SETTINGS="profiles"\n', encoding="utf-8")
    every = {
        "format": 1,
        "os": ["linux", "windows", "macos"],
        "surfaces": [surface or flag],
        "own": OWN,
        "history": [],
    }
    found = settings.faults(repo, {**every, **own}, FILES)
    # Each test takes a setting or two, so the rest count only where it says so.
    return [one for one in found if "not_taken" in own or "not_taken" not in one]


def spec(name: str, **option: object) -> dict[str, str]:
    """Return a role that takes one setting."""
    main = {"options": {name: option}}
    return {SPEC: yaml.safe_dump({"argument_specs": {"main": main}})}


def case(text: str) -> dict[str, str]:
    """Return a script with one flag that is right, and another arm."""
    return {"in.sh": f"case $1 in\n--uninstall) x ;;\n{text}\nesac\n"}


def param(text: str) -> dict[str, str]:
    """Return a script with one parameter, and a function's own after it."""
    block = f"param(\n    # $Old was here.\n    {text}\n)\n"
    return {"set.ps1": f"{block}function Get-It {{ param([string]$Level) }}\n"}


@pytest.mark.parametrize(
    ("files", "surface", "said"),
    [
        (spec("hyperi_leave_out", type="raw", default=[]), SPECS, None),
        (spec("hyperi_test_profiles", type="raw", default=[]), SPECS, None),
        (spec("hyperi_leave_out", type="raw", default=""), SPECS, 'defaults to ""'),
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
        (spec("attack_labels", type="bool"), SPECS, "starts with neither"),
        (spec("hyperi_forward", type="bool", default=1), SPECS, "defaults to 1"),
        (spec("hyperi_forward", type="bool", default="{{ x }}"), SPECS, "can't read"),
        (
            {
                **spec("hyperi_attack_labels", type="bool", default=False),
                "roles/hyperi_test/defaults/main.yml": "hyperi_attack_labels: true\n",
            },
            SPECS,
            "defaults to true",
        ),
        (
            {
                SPEC: "argument_specs:\n  main: {}\n"
                "  check: {options: {hyperi_level: {}, hyperi_forward: {type: bool}}}\n"
            },
            SPECS,
            "hyperi_level is in neither",
        ),
        ({SPEC: "a: 1"}, SPECS, "can't be read: KeyError"),
        (
            {
                **spec("hyperi_forward", type="bool"),
                "roles/hyperi_test/defaults/main.yml": "hyperi_test_level: high\n",
            },
            SPECS,
            "sets hyperi_test_level, which no option names",
        ),
        (
            {
                **spec("hyperi_forward", type="bool"),
                "roles/hyperi_test/defaults/main.yaml": "hyperi_forward: false\n",
            },
            SPECS,
            "belong in defaults/main.yml",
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
        (param('[string]$TlsCheckProfile = "cnsa"'), PS1, 'defaults to "cnsa"'),
        (param("[string]$TlsCheckProfile = $env:X"), PS1, "can't read"),
        (param("[int]$ReceiverPortAudit = 12201 + 5"), PS1, "can't read"),
        (param("[string[]]$LeaveOut = @('iis')"), PS1, 'defaults to ["iis"]'),
        (param("[string]$LeaveOut = ''"), PS1, None),
        (param("[bool]$Forward = $False"), PS1, "defaults to false"),
        (param("[switch]$Purge = $false"), PS1, None),
        (param("[switch]$Forward"), PS1, "defaults to false"),
        (param("[bool]$Forward"), PS1, "defaults to false"),
        (param("[Parameter(Mandatory)][bool]$Forward"), PS1, None),
        (param("[Parameter(Mandatory = $true)][bool]$Forward"), PS1, None),
        (
            param("[Parameter(HelpMessage = 'mandatory')][bool]$Forward"),
            PS1,
            "defaults to false",
        ),
        (
            param("[Parameter(Mandatory = $false)][bool]$Forward"),
            PS1,
            "defaults to false",
        ),
        (param("[ValidateSet('True','False')][string]$Purge = 'False'"), PS1, None),
        (param("[Alias('Level')][switch]$Purge"), PS1, "-Level is in neither"),
        (param("[switch]$leave_out"), PS1, "has an underscore"),
        (param("[switch]$Purge, $Level"), PS1, "-Level is in neither"),
        (param("[switch]$Purge, $AttackLabels"), PS1, "has no type"),
        (param("[Nullable[int]]$ReceiverPortAudit"), PS1, "is a nullable[int]"),
        (param("[ValidateSet('true','false')][int]$Forward"), PS1, "is a int"),
        (param('[ValidateSet("false", "true")][string]$AttackLabels'), PS1, None),
        (param("[ValidatePattern('^[(,]')][string]$ReceiverAddress"), PS1, None),
        (param("[switch]$Purge # was [string]$Level"), PS1, None),
        ({"set.ps1": "<# param([int]$X) #>\nParam([switch]$Purge)\n"}, PS1, None),
        (
            case(
                "--profiles=* | -p) y ;;\n--) ;;\n--*) no ;;\n'--uninstall --purge') z ;;"
            ),
            SH,
            None,
        ),
        (case("--level|--level=*) y ;;"), SH, "--level is in neither"),
        (case("-l|--level) y ;;"), SH, "--level is in neither"),
        (case('"--level") y ;;'), SH, "--level is in neither"),
        (case("--purge) y ;; --ip6) z ;;"), SH, "--ip6 is in neither"),
        (case("--le*) y ;;"), SH, "no flag in '--le*'"),
        (case("--level | \\\n--profiles) y ;;"), SH, "--level is in neither"),
        (case('"--level"=*) y ;;'), SH, "--level is in neither"),
        (case("--bad$(suffix)) y ;;"), SH, "no case arm in"),
        (case("-h) cat <<EOF\n --level) x\nEOF\n;;"), SH, None),
        (
            {"in.sh": 'KEYS="profiles \\\nleave_out level"\n'},
            LIST,
            "in.sh: level is in neither",
        ),
        ({"in.sh": 'KEYS="profiles"\nKEYS+=" level"\n'}, LIST, "isn't set once"),
        ({"in.sh": 'KEYS="profiles"\n: && KEYS="$KEYS x"\n'}, LIST, "isn't set once"),
        ({"in.sh": 'KEYS="profiles"$MORE\n'}, LIST, "isn't set once"),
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


def test_a_shared_setting_nothing_takes_needs_a_reason(tmp_path: Path) -> None:
    """A repo can't pass over one of them without saying so, or say so of one it takes."""
    rows = FILES[settings.SHARED]["settings"]
    names = [row["name"] for row in rows if "linux" in row.get("os", ["linux"])]
    left = [name for name in names if name != "purge"]

    def missed(taken: list[str], *given: str) -> list[str]:
        files = {"in.sh": f'KEYS="{" ".join(taken)}"\n'}
        said = [{"name": name, "why": "a test"} for name in given]
        return told(tmp_path, files, LIST, os=["linux"], not_taken=said)

    assert missed(names) == missed(left, "purge") == []
    # (what a file takes, what the list says none does, what the check says)
    for taken, given, want in (
        (left, [], "nothing takes purge"),
        (names, ["purge"], "a file takes it"),
        (names, ["noise_filter"], "it's for another OS"),
        (left, ["purge", "purge"], "twice in not_taken"),
        (names, ["level"], "it's no shared setting"),
    ):
        (found,) = missed(taken, *given)
        assert want in found


@pytest.mark.parametrize(
    ("name", "line", "said"),
    [
        ("a.yml", f"x: {VARIABLE}", "it's `tls-check` in `profiles` now"),
        ("a.yml", f"x: {{{{ vars.{VARIABLE} }}}}", "it's `tls-check` in"),
        ("a.yml", "x: hyperi_tls_check_profile", None),
        ("a.yml", f"x: my.{KEY}", None),
        ("a.md", f"Set `{KEY}`.", "it's `profiles` now"),
        ("a.md", "Our tls compliance", 'say "TLS check"'),
        ("a.md", "Our CNSA checks", 'say "TLS check"'),
        ("a.md", "Each MITRE tag", 'say "ATT&CK labels"'),
        ("a.py", "# TLS compliance", None),
        ("old/a.yml", f"x: {VARIABLE}", None),
        ("shared/a.json", VARIABLE, None),
        ("shared/a.md", VARIABLE, "it's `tls-check` in"),
        ("a.bin", f"\0 {VARIABLE}", None),
    ],
)
def test_an_old_name_or_word_is_told(
    tmp_path: Path, name: str, line: str, said: str | None
) -> None:
    """A retired name counts in any file but the history, and a word in the docs alone."""
    pin = {settings.PIN: json.dumps({"files": {"a.json": ""}})}
    found = told(tmp_path, {name: f"\n{line}\n", **pin}, None, history=["old"])
    assert found == [] if said is None else (len(found) == 1 and said in found[0])
    assert said is None or found[0].startswith(f"{name}:2: ")


def test_an_old_name_is_told_however_a_file_spells_it(tmp_path: Path) -> None:
    """A YAML file has a dotted name as one mapping in another, and Windows writes UTF-16."""
    outer, inner = KEY.split(".")
    files = {
        "a.yml": f"x: !vault y\nconfig:\n  {outer}:\n    {inner}: high\n",
        "b.yml": f"{inner}: 1",
    }
    (found,) = told(tmp_path, files, None)
    assert found == f"a.yml: {KEY}: it's `profiles` now"
    # An alias can stand for the mapping it is in.
    text = f"x: &x\n  y: *x\n  {outer}: {{{inner}: high}}\n"
    (found,) = told(tmp_path, {"a.yml": text}, None)
    assert found == f"a.yml: {KEY}: it's `profiles` now"
    deep = f"{outer} {inner}: {'[' * 5000}"
    assert told(tmp_path, {"a.yml": deep}, None) == []
    (tmp_path / "a.yml").write_text(f"# {VARIABLE}", encoding="utf-16")
    (found,) = told(tmp_path, {}, None)
    assert found.startswith(f"a.yml:1: {VARIABLE}")


def test_this_repo_has_the_shared_settings() -> None:
    """The check passes here, so CI fails on a change alone."""
    own = rules.parse((rules.ROOT / settings.OWN).read_text(encoding="utf-8"))
    assert settings.faults(rules.ROOT, own, FILES) == []
    found = settings.faults(rules.ROOT, {**own, "own": []}, FILES)
    for name in ("tap", "discover.services", "checks.tls.live"):
        assert any(f" {name} is in neither" in one for one in found), found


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
        ({"what": "One | two"}, "does not match"),
        (
            {"type": "text", "default": "", "agent": "checks.tls.profile"},
            "another default",
        ),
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
    assert "| `leave_out` | `[]` |" in page and "\nold\n" not in page
    with pytest.raises(ValueError, match="no <!--"):
        settings.filled("no marks", FILES[settings.SHARED])


# A service definition, a site's own check and Ansible's requirements.yml each have one of these.
NOT_A_CONFIG = {"id", "read", "collections"}


def examples() -> Iterator[Any]:
    """Yield each YAML block of the docs that shows some of the agent's config."""
    for page in [rules.ROOT / "README.md", *sorted(rules.ROOT.glob("docs/*.md"))]:
        text = page.read_text(encoding="utf-8")
        for block in re.finditer(r"(?ms)^```yaml\n(.*?)^```", text):
            # YAML 1.1 reads `off` as false, and the agent as a word.
            value = yaml.safe_load(re.sub(r"(?m): (on|off)$", r": '\1'", block[1]))
            if isinstance(value, list) or not value.keys() & NOT_A_CONFIG:
                line = text.count("\n", 0, block.start()) + 1
                yield pytest.param(value, id=f"{page.name}:{line}")


@pytest.mark.parametrize("example", list(examples()))
def test_a_yaml_example_is_part_of_a_config(example: Any) -> None:
    """An example holds what the schema allows, with the settings it leaves out left unasked."""
    assert rules.schema_faults("", example, partial(CONFIG)) == []


@pytest.mark.parametrize(
    "example",
    [
        {"attack_label": True},
        {"sink": {"type": "http", "endpoint": "https://receiver.example.com"}},
        {"discover": {"overrides": {"nps": {"pathz": []}}}},
    ],
)
def test_an_example_with_a_wrong_name_fails(example: Any) -> None:
    """A name of another kind of sink, or inside a map of settings, is wrong as well."""
    assert rules.schema_faults("", example, partial(CONFIG)) != []


def partial(node: Any) -> Any:
    """Return a schema that lets any setting be left out."""
    if isinstance(node, list):
        return [partial(one) for one in node]
    if not isinstance(node, dict):
        return node
    found = {}
    for key, one in node.items():
        if key == "not":
            found[key] = one
        elif key == "oneOf":
            # Without what each kind requires, a part can be more than one of them.
            found["anyOf"] = partial(one)
        elif key != "required" or isinstance(one, dict):
            found[key] = partial(one)
    return found


if __name__ == "__main__":
    sys.exit(pytest.main(["-q", __file__]))
