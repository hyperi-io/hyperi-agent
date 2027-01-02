# /// script
# requires-python = ">=3.15"
# dependencies = ["jsonschema==4.26.0", "pytest==9.2.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_triggers.py
# Purpose:   Tests scripts/triggers.py
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_triggers.py
"""Tests for scripts/triggers.py."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

import rules
import triggers

FILES = rules.load(rules.ROOT)
FAMILIES = ["logs", "sudo", "kernel"]


def good() -> dict[str, Any]:
    """Return a trigger file with two rows and one family that has none."""
    return {
        "format": 1,
        "setup": [["useradd", "-m", "tester"]],
        "cleanup": [["userdel", "-r", "tester"]],
        "rows": [
            {
                "family": "logs",
                "goal": "logs-cleared",
                "levels": ["low"],
                "do": [["sh", "-c", ": >/var/log/auth.log"]],
                "expect": ["session"],
                "shows": ["{marker}"],
            },
            {
                "family": "sudo",
                "levels": ["medium", "developer", "nginx"],
                "as": "login",
                "needs": {"os_releases": ["debian-13"]},
                "do": [["sudo", "true"]],
                "undo": [["sudo", "-k"]],
                "expect": ["sudo"],
            },
        ],
        "untested": [{"family": "kernel", "reason": "It would load a module"}],
    }


def found(change: dict[str, Any], families: list[str] | None = None) -> list[str]:
    """Return the faults of the good file with its first row changed."""
    file = good()
    file["rows"][0] |= change
    return [*triggers.faults(file, FILES, families)]


def test_a_file_that_covers_every_family_passes() -> None:
    assert found({}, FAMILIES) == found({}) == []


@pytest.mark.parametrize(
    ("change", "fault"),
    [
        ({"goal": "no-such-goal"}, "logs: no goal is called no-such-goal"),
        ({"levels": ["lowest"]}, "logs: no level, overlay or service is called lowest"),
        ({"do": ["rm -rf /tmp/x"]}, "triggers: rows/0/do/0: "),
        ({"do": []}, "triggers: rows/0/do: "),
        ({"as": "root"}, "triggers: rows/0/as: "),
        ({"expect": ["a", "a"]}, "triggers: rows/0/expect: "),
        ({"shows": []}, "triggers: rows/0/shows: "),
        ({"needs": {}}, "triggers: rows/0/needs: "),
        ({"family": "logs\n"}, "triggers: rows/0/family: "),
        ({"when": "always"}, "triggers: rows/0: "),
        ({"family": "kernel"}, "kernel: has a row and is under untested"),
    ],
)
def test_a_row_that_is_wrong_is_named(change: dict[str, Any], fault: str) -> None:
    assert [one[: len(fault)] for one in found(change)] == [fault]


def test_a_family_with_no_trigger_and_a_trigger_with_no_family_both_fail() -> None:
    assert found({}, [*FAMILIES, "mounts"]) == [
        "mounts: no row, and no reason under untested"
    ]
    assert found({}, ["logs", "sudo"]) == ["kernel: no rule has this family"]
    file = good()
    file["untested"] *= 2
    assert [*triggers.faults(file, FILES)] == ["kernel: twice under untested"]


def test_a_family_proven_elsewhere_may_have_a_row_and_needs_none() -> None:
    proven = ["sudo", "registry"]
    wanted = ["logs", "kernel", "registry", "sudo"]
    assert [*triggers.faults(good(), FILES, iter(wanted), proven)] == []
    assert [*triggers.faults(good(), FILES, wanted[:3], ["kernel", "gone"])] == [
        "registry: no row, and no reason under untested",
        "kernel: proven by another test and under untested",
        "gone: no rule has this family",
        "sudo: no rule has this family",
    ]


def test_a_row_lists_every_level_its_rules_log_at() -> None:
    collect = {
        "rules": [
            {"id": "session", "collect": ["low"]},
            {"id": "sudo", "collect": ["high", "jump"]},
        ]
    }
    file = good()
    file["rows"][0]["levels"] = ["low", "medium", "high"]
    file["rows"][1]["levels"] = ["jump", "high"]
    assert [*triggers.level_faults(file, collect, FILES)] == []
    file["rows"][0]["levels"] = ["low"]
    file["rows"][1]["expect"] = ["sudo", "gone"]
    assert [*triggers.level_faults(file, collect, FILES)] == [
        "logs: its rules log at high, low, medium",
        "sudo: expects gone, and no rule has that id",
    ]


def test_a_repo_without_the_list_of_levels_takes_any_name() -> None:
    files = {
        name: file for name, file in FILES.items() if not name.endswith("labels.json")
    }
    file = good()
    file["rows"][0]["levels"] = ["lowest"]
    assert [*triggers.faults(file, files)] == []


@pytest.mark.parametrize(
    ("families", "code", "says"),
    [
        ("logs\nsudo\n\nkernel\n", 0, "2 rows, 1 families untested with a reason\n"),
        ("logs\nsudo\nkernel\nmounts\n", 1, "mounts: no row, "),
        ("\n", 2, ""),
    ],
)
def test_the_command_says_what_is_missing(
    families: str,
    code: int,
    says: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file, names = tmp_path / "triggers.json", tmp_path / "families"
    file.write_text(json.dumps(good()), encoding="utf-8")
    names.write_text(families, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["", str(file), "--families", str(names)])
    try:
        ended = triggers.main()
    except SystemExit as stop:
        ended = stop.code
    assert ended == code
    assert capsys.readouterr().out.startswith(says)


@pytest.mark.parametrize(
    ("options", "says"),
    [
        (["--proven", "names"], "--proven needs --families or --collect"),
        (["--families", "names", "--proven", "names"], "name one file"),
    ],
)
def test_the_list_of_families_proven_elsewhere_is_a_second_file(
    options: list[str],
    says: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["", "triggers.json", *options])
    with pytest.raises(SystemExit):
        triggers.main()
    assert says in capsys.readouterr().err


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
