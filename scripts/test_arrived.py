# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_arrived.py
# Purpose:   Tests tests/arrival/arrived.py and the shared cases beside it
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_arrived.py
"""Tests for tests/arrival/arrived.py."""

import json
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ARRIVAL = ROOT / "tests/arrival"
sys.path.insert(0, str(ARRIVAL))

import arrived  # noqa: E402

MARK = "mark0001"
AUDIT = "type={} msg=audit(1798686000.123:{}): {}"
CRON = [
    AUDIT.format("SYSCALL", 41, 'auid=1000 exe="/usr/bin/dash" key="T1053.003_cron"'),
    AUDIT.format("PATH", 41, f'item=1 name="/etc/cron.d/{MARK}" nametype=CREATE'),
]
SUDO = [
    AUDIT.format("SYSCALL", 42, 'auid=1000 exe="/usr/bin/dash" key="sudoers"'),
    AUDIT.format("PATH", 42, f'item=1 name="/etc/sudoers.d/{MARK}" nametype=CREATE'),
]
LINES = [json.dumps({"message": arrived.numbered(MARK, n)}) for n in (1, 2)]
LINUX = [
    json.dumps({"message": f"{MARK} said", "original": f"<12>x: {MARK} said"}),
    f"<86>useradd[7]: new user: name={MARK}, UID=1001",
    *CRON,
    *SUDO,
    *LINES,
]


def check(sent: list[str], *, first: int = 1, outage: bool = False) -> list[str]:
    """Return what is wrong with records from a Linux host with our audit rules."""
    picked = arrived.cases(arrived.CASES, "linux", "low", ["audit"])
    text = "\n".join(sent)
    return arrived.faults(text, picked, MARK, lines=2, first=first, outage=outage)


def windows(log: str, number: int, text: str) -> str:
    """Return a Windows event as a receiver writes it."""
    return json.dumps({"winlog": {"channel": log, "event_id": number, "data": text}})


@pytest.mark.parametrize(
    ("os", "level", "have", "expected"),
    [
        ("linux", "low", [], {"program-line", "account-added"}),
        (
            "linux",
            "high",
            ["audit"],
            {"program-line", "account-added", "startup-entry-added", "sudo-rule-added"},
        ),
        (
            "windows",
            "low",
            [],
            {
                "program-line",
                "account-added",
                "startup-entry-added",
                "service-installed",
            },
        ),
        ("macos", "high", [], set()),
        ("macos", "low", ["integration"], {"account-added", "startup-entry-added"}),
    ],
)
def test_a_host_is_asked_for_what_its_level_shows(
    os: str, level: str, have: list[str], expected: set[str]
) -> None:
    assert set(arrived.cases(arrived.CASES, os, level, have)) == expected


def test_the_firewall_rule_waits_for_medium_on_windows() -> None:
    low = arrived.cases(arrived.CASES, "windows", "low", [])
    medium = arrived.cases(arrived.CASES, "windows", "medium", [])
    assert set(medium) - set(low) == {"firewall-rule-added"}


@pytest.mark.parametrize("os", ["linux", "windows", "macos"])
def test_a_plan_makes_every_event_and_undoes_it(os: str) -> None:
    have = ["audit", "integration"]
    picked = arrived.cases(arrived.CASES, os, "high", have)
    plan = list(arrived.commands(picked, MARK, os, 3))
    undone = sum("undo" in on for on in picked.values())
    assert len(plan) == len(picked) + 3 + undone
    assert all(MARK in one and "{marker}" not in one for one in plan)


@pytest.mark.parametrize(
    ("sent", "expected"),
    [
        (LINUX, []),
        ([], ["did not arrive"] * 4 + ["2 of 2 lines did not arrive"]),
        (LINUX[1:], ["program-line: did not arrive"]),
        # The file's path arrived and the line with who did it and the key didn't.
        (LINUX[:2] + CRON[1:] + SUDO + LINES, ["startup-entry-added: did not arrive"]),
        (LINUX[:-1], ["1 of 2 lines did not arrive, the first is 2"]),
        ([*LINUX, LINES[0]], ["1 lines arrived more than once, one is 1"]),
        ([*LINUX, CRON[0]], ["1 audit records arrived more than once"]),
        # The receiver's own time in front doesn't make it another record.
        (
            [*LINUX, f"<13>Dec 31 21:00:00 web1 {CRON[0]}"],
            ["1 audit records arrived more than once"],
        ),
        # Taking the file off again isn't the event.
        (
            [one.replace("=CREATE", "=DELETE") for one in LINUX],
            ["startup-entry-added: did not", "sudo-rule-added: did not"],
        ),
        # Another run's marker that starts or ends with this one.
        (
            [one.replace(MARK, f"{MARK}2") for one in LINUX],
            ["did not arrive"] * 4 + ["2 of 2 lines did not arrive"],
        ),
        (
            [one.replace(MARK, f"x{MARK}") for one in LINUX],
            ["did not arrive"] * 4 + ["2 of 2 lines did not arrive"],
        ),
        (
            [one.replace(MARK, "mark0002") for one in LINUX],
            ["did not arrive"] * 4 + ["2 of 2 lines did not arrive"],
        ),
    ],
)
def test_what_is_missing_or_repeated_is_named(
    sent: list[str], expected: list[str]
) -> None:
    wrong = check(sent)
    assert len(wrong) == len(expected)
    assert all(part in one for part, one in zip(expected, wrong, strict=True))


def test_an_outage_excuses_a_repeat_and_not_a_loss() -> None:
    assert check([*LINUX, LINES[0], CRON[0]], outage=True) == []
    assert check(LINUX[:-1], outage=True) == [
        "1 of 2 lines did not arrive, the first is 2"
    ]


@pytest.mark.parametrize("name", ["account-added", "startup-entry-added"])
def test_on_a_mac_taking_it_away_is_not_the_event(name: str) -> None:
    on = arrived.cases(arrived.CASES, "macos", "low", ["integration"])[name]
    for command, shown in (("do", True), ("undo", False)):
        args = on[command].replace("{marker}", MARK).split()
        record = arrived.records(json.dumps({"event": {"args": args}}))
        assert arrived.shows(record, on, MARK) is shown, command


def test_an_audit_record_in_fields_that_came_twice_is_told() -> None:
    record = {"id": "audit(1798686000.123:44)", "type": "PATH", "name": f"/etc/{MARK}"}
    said = ["1 audit records arrived more than once"]
    assert check([*LINUX, *[json.dumps(record)] * 2]) == said


def test_a_line_before_the_first_asked_for_may_be_lost() -> None:
    late = LINUX[:-2] + LINUX[-1:]
    assert check(late) == ["1 of 2 lines did not arrive, the first is 1"]
    assert check(late, first=2) == []


def test_the_start_of_the_program_that_wrote_a_line_is_not_the_line() -> None:
    line = arrived.numbered(MARK, 1)
    started = windows("Security", 4688, f"eventcreate /D {line}")
    written = windows("Application", 900, line)
    no_id = json.dumps({"channel": "Security", "message": line})
    picked = arrived.cases(arrived.CASES, "windows", "low", [])
    for sent, lost in (
        ([started], 1),
        ([no_id], 1),
        ([written], 0),
        ([started, written], 0),
    ):
        wrong = arrived.faults(
            "\n".join(sent), picked, MARK, lines=1, first=1, outage=False
        )
        assert sum("lines did not" in one for one in wrong) == lost, wrong


@pytest.mark.parametrize(
    "start",
    [
        lambda said: json.dumps({"event": {"args": ["logger", said]}}),
        lambda said: json.dumps({"args": f"logger {said}"}),
        lambda said: json.dumps({"type": "EXECVE", "a0": "logger", "a1": said}),
        lambda said: json.dumps({"MESSAGE": f'EXECVE argc=2 a0="logger" a1="{said}"'}),
        lambda said: AUDIT.format("EXECVE", 43, f'argc=2 a0="logger" a1="{said}"'),
        lambda said: AUDIT.format("EXECVE", 43, f'a1_len=9000 a1[0]="{said}"'),
    ],
)
def test_the_start_of_logger_is_not_the_line_it_wrote(
    start: Callable[[str], str],
) -> None:
    line, said = start(arrived.numbered(MARK, 1)), start(f"{MARK} said")
    lost = ["1 of 2 lines did not arrive, the first is 1"]
    assert check([*LINUX[:-2], line, LINES[1]]) == lost
    assert check([*LINUX[1:], said]) == ["program-line: did not arrive"]
    assert check([*LINUX, line, said]) == []


def test_a_line_that_has_a_setting_like_an_argument_arrived() -> None:
    line = f"<12>web1 app: a1=x {arrived.numbered(MARK, 1)}"
    assert check([*LINUX[:-2], line, LINES[1]]) == []


def test_a_field_that_ends_like_the_id_and_a_log_named_in_the_text_dont_count() -> None:
    on = arrived.cases(arrived.CASES, "windows", "low", [])["account-added"]
    other = {"channel": "System", "parent_event_id": 4720, "text": f"Security {MARK}"}
    for fields in (
        other,
        {**other, "channel": "Security"},
        {**other, "event_id": 4720},
    ):
        record = arrived.records(json.dumps(fields))
        assert not arrived.shows(record, on, MARK), fields


@pytest.mark.parametrize(
    ("log", "number", "shown"),
    [("Security", 4720, True), ("Security", 47, False), ("System", 4720, False)],
)
def test_a_windows_event_needs_its_log_and_id(
    log: str, number: int, shown: bool
) -> None:
    on = arrived.cases(arrived.CASES, "windows", "low", [])["account-added"]
    record = arrived.records(windows(log, number, MARK))
    assert arrived.shows(record, on, MARK) is shown


def test_each_case_is_at_its_goals_level() -> None:
    goals = json.loads((ROOT / "rules/profiles/goals.json").read_text(encoding="utf-8"))
    levels = {goal["id"]: goal["on"] for goal in goals["goals"]}
    file = json.loads(arrived.CASES.read_text(encoding="utf-8"))
    for case in file["cases"]:
        for os, on in case["os"].items():
            for one in on["has"]:
                re.compile(one.replace("{marker}", MARK))
            if "goal" in case:
                assert on["by"] in levels[case["goal"]][os]["by"], (case["id"], os)


# The Python of RHEL 9, which a throwaway host can have.
OLD = ["uv", "run", "--no-project", "--python", "3.9", "python"]


@pytest.mark.parametrize(
    ("python", "sent", "code", "says"),
    [
        ([sys.executable], LINUX, 0, "4 events and 2 lines arrived"),
        ([sys.executable], [], 1, "did not arrive"),
        (OLD, LINUX, 0, "4 events and 2 lines arrived"),
    ],
)
def test_the_command_ends_with_what_it_found(
    tmp_path: Path, python: list[str], sent: list[str], code: int, says: str
) -> None:
    took = tmp_path / "arrived.ndjson"
    took.write_text("\n".join(sent), encoding="utf-8", newline="\n")
    command = [*python, str(ARRIVAL / "arrived.py"), "check", "--os", "linux"]
    command += ["--marker", MARK, "--have", "audit", "--lines", "2", str(took)]
    ran = subprocess.run(  # noqa: S603
        command, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    assert ran.returncode == code
    assert says in ran.stdout + ran.stderr


def test_a_check_of_nothing_is_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "none").write_text("", encoding="utf-8")
    asked = ["check", "--os", "macos", "--marker", MARK, str(tmp_path / "none")]
    monkeypatch.setattr(sys, "argv", ["arrived.py", *asked])
    with pytest.raises(SystemExit, match="2"):
        arrived.main()


@pytest.mark.parametrize(
    "option",
    [
        ("--lines", "100000"),
        ("--lines", "-1"),
        ("--first", "0"),
        ("--first", "3"),
        ("--marker", "Mark0001"),
        ("--os", "macos"),
    ],
)
def test_the_command_refuses_a_number_or_marker_it_cannot_use(
    monkeypatch: pytest.MonkeyPatch, option: tuple[str, str]
) -> None:
    asked = ["arrived.py", "plan", "--os", "linux", "--marker", MARK, "--lines", "2"]
    monkeypatch.setattr(sys, "argv", [*asked, *option])
    with pytest.raises(SystemExit, match="2"):
        arrived.main()


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
