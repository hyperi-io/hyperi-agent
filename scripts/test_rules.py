# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0", "jsonschema>=4.26.0,<5"]
# ///
# Project:   hyperi-agent
# File:      scripts/test_rules.py
# Purpose:   Tests the shared event rules' checks, their report and the pin of a copy
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_rules.py
"""Tests for scripts/rules.py, scripts/shared_files.py and scripts/wef_lists.py."""

import copy
import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
import shared_files
import wef_lists

import rules

FILES = rules.load(rules.ROOT)
NOISE = {name: f"rules/noise/{name}.json" for name in ("windows", "macos")}
SAMPLES = {name: f"rules/samples/{name}.json" for name in ("windows", "macos")}
SID = "S-1-5-18"
NO_FORM = ".json: rules/"
WINDOWS = {
    "id": "test-windows",
    "rev": 1,
    "source": "windows-event",
    "channel": "Security",
    "event_ids": [5156],
    "match": [
        {"field": "SubjectUserSid", "equals": SID},
        {"field": "ServiceName", "equals": ["one", "two"]},
        {"field": "ObjectName", "equals": "kept", "not": True},
    ],
    "drop": "noise",
    "why": "Made up.",
    "hides": "Nothing.",
    "measured": [{"on": "a host", "of": "HA, low", "records": 0.02, "bytes": 0.001}],
}
MACOS = {
    **{key: WINDOWS[key] for key in ("rev", "drop", "why", "hides", "measured")},
    "id": "test-macos",
    "source": "macos-log",
    "process": "exampled",
    "match": [
        {"field": "processImagePath", "equals": "/usr/libexec/exampled"},
        {"field": "formatString", "prefix": "Checked "},
    ],
}
IN_WINDOWS = {
    "channel": "Security",
    "event_id": 5156,
    "SubjectUserSid": SID,
    "ServiceName": "ONE",
}
TAKEN = IN_WINDOWS | {"ObjectName": "x"}
IN_MACOS = {
    "process": "exampled",
    "processImagePath": "/usr/libexec/exampled",
    "formatString": "Checked %s",
}
FIXED = WINDOWS["match"][0]
PATH, WORDS = MACOS["match"]


def with_drops(windows: dict = WINDOWS, macos: dict = MACOS) -> dict:
    """Return the repo's files with a drop a platform, and records that prove each."""
    files = copy.deepcopy(FILES)
    for name, rule, record, kept in (
        ("windows", windows, TAKEN, IN_WINDOWS),
        ("macos", macos, IN_MACOS, IN_MACOS | {"formatString": "Other"}),
    ):
        files[NOISE[name]]["rules"] = [copy.deepcopy(rule)]
        files[SAMPLES[name]]["tests"] = [
            {"rule": rule["id"], "dropped": True, "record": dict(record)},
            {"rule": rule["id"], "dropped": False, "record": dict(kept)},
        ]
    files[SAMPLES["macos"]]["attacks"] = [{"name": "x", "record": {"process": "sudo"}}]
    return files


def changed(rule: dict, **more: object) -> dict:
    """Return a copy of a rule with fields replaced, or taken out where one is None."""
    return {key: value for key, value in (rule | more).items() if value is not None}


def match(*lines: dict) -> dict:
    """Return a match as a change to a rule."""
    return {"match": list(lines)}


def service(**line: object) -> dict:
    """Return a match on LocalSystem and on a service's name."""
    return match(FIXED, {"field": "ServiceName", **line})


def test_the_rules_here_are_whole_and_the_query_lists_are_theirs() -> None:
    """The files here pass, and so do the made-up drops the other tests break."""
    assert rules.faults(FILES) == []
    assert rules.faults(with_drops()) == []
    written = wef_lists.lists(FILES["rules/collect/windows.json"]["rules"])
    committed = wef_lists.ASSETS.glob("*.xml")
    assert written == {p.name: p.read_text(encoding="utf-8") for p in committed}


@pytest.mark.parametrize(
    ("change", "want"),
    [
        ({"hides": None}, NO_FORM),
        ({"drop": "all"}, NO_FORM),
        ({"id": "Test"}, NO_FORM),
        ({"why": "a\nb"}, NO_FORM),
        ({"source": "macos-log"}, NO_FORM),
        ({"why": "a ]]> b"}, "`]]>` ends an XML text"),
        ({"id": "win-sysmon"}, "two rules have this id"),
        (
            {"measured": [{"on": "a", "of": "b", "records": 0.009, "bytes": 0.0}]},
            "under 1%",
        ),
        (match({"field": "NoField", "equals": "x"}), "has no NoField"),
        (match(FIXED), "nothing narrows it"),
        (service(equals="x", **{"not": True}), "nothing narrows it"),
        (match(FIXED | {"not": True}, *WINDOWS["match"][1:]), "can't choose"),
        ({"channel": "Application"}, "can't choose"),
        ({"channel": "Microsoft-Windows-Sysmon/Operational"}, "Sysmon's own config"),
        (service(prefix="x"), "`equals` alone"),
        (service(equals='a"b'), "double quote"),
        (service(equals=[str(n) for n in range(19)]), "over 20 values and event ids"),
        (match(FIXED, {"field": "ProcessName", "equals": "C:\\a.exe"}), "a program"),
        ({"event_ids": [4688]}, "exact command line"),
    ],
)
def test_a_windows_drop_that_lacks_something_fails(change: dict, want: str) -> None:
    """Each broken drop is named with what is wrong with it."""
    found = rules.faults(with_drops(windows=changed(WINDOWS, **change)))
    assert any(want in fault for fault in found), found


@pytest.mark.parametrize(
    ("change", "want"),
    [
        (match(PATH, {"field": "eventMessage", "contains": "x"}), "`prefix` alone"),
        (match(PATH, WORDS | {"prefix": "%{public}s"}), "before the first %"),
        (match(PATH | {"equals": "/usr/local/bin/x"}, WORDS), "can't choose"),
        (match(PATH | {"equals": "/usr/bin/../local/x"}, WORDS), "can't choose"),
        (match(PATH | {"field": "senderImagePath"}, WORDS), "can't choose"),
        (match(WORDS), "can't choose"),
    ],
)
def test_a_macos_drop_that_lacks_something_fails(change: dict, want: str) -> None:
    """It needs a path only macOS writes, beside the start of a message's fixed words."""
    found = rules.faults(with_drops(macos=changed(MACOS, **change)))
    assert any(want in fault for fault in found), found


def test_a_drop_is_proven_on_stored_records_and_takes_no_attack() -> None:
    """A drop needs records on both sides, and none ships where no attack is stored."""
    windows, macos = SAMPLES["windows"], SAMPLES["macos"]
    attack = {"name": "made up", "record": TAKEN}
    edits: tuple[tuple[Callable[[dict], object], str], ...] = (
        (lambda f: f[macos].update(attacks=[]), "no drop ships on macos"),
        (lambda f: f[windows]["tests"].pop(), "a close one it keeps"),
        (lambda f: f[windows]["tests"][1].update(dropped=True), "wrong on the test"),
        (
            lambda f: f[windows]["tests"][1]["record"].update(ObjectName="kept"),
            "lacks ObjectName",
        ),
        (lambda f: f[windows]["attacks"].append(attack), "attack record `made up`"),
    )
    for edit, want in edits:
        files = with_drops()
        edit(files)
        found = rules.faults(files)
        assert any(want in fault for fault in found), (want, found)
    # Published lists drop every 4648 a service host logs, which `runas` leaves too.
    published = changed(WINDOWS, event_ids=[4648]) | match(
        {"field": "ProcessName", "equals": "c:\\windows\\system32\\SVCHOST.exe"}
    )
    fields = FILES["rules/fields.json"]["windows-event"]
    stored = [one["record"] for one in FILES[windows]["attacks"]]
    assert [rules.holds(published, one, fields) for one in stored].count(True) == 1


def test_a_missing_field_matches_no_line() -> None:
    """A `not` line needs its field there and every value to miss."""
    fields = FILES["rules/fields.json"]["windows-event"]
    for record, taken in (
        (TAKEN, True),
        (IN_WINDOWS, False),
        (TAKEN | {"ObjectName": "KEPT"}, False),
        (TAKEN | {"ServiceName": "three"}, False),
        (TAKEN | {"channel": "System"}, False),
        (TAKEN | {"event_id": 5157}, False),
    ):
        assert rules.holds(WINDOWS, record, fields) == taken, record


@pytest.mark.parametrize(
    ("change", "want"),
    [
        ({"label": ["T9999"]}, "not in ATT&CK"),
        ({"label": ["T1026"]}, "named no replacement"),
        ({"label": ["T1562.001"]}, None),
        ({"label": ["T1053", "T1053"]}, NO_FORM),
        ({"key": "T1053_x"}, "starts with a technique"),
        ({"key": "a b"}, NO_FORM),
        ({"key": "k" * 65}, NO_FORM),
        ({"key": "k" * 64, "label": [f"T1546.0{n:02}" for n in range(1, 17)]}, None),
        ({"source": "macos-key"}, "belongs in another file"),
        ({"key": "sudo"}, "two rules have it"),
    ],
)
def test_a_label_names_a_technique_mitre_has(change: dict, want: str | None) -> None:
    """A retired id with a replacement passes, and the notes name it."""
    files = copy.deepcopy(FILES)
    made = {"id": "test-key", "source": "audit-key", "key": "made_up", "label": []}
    files["rules/labels/linux.json"]["rules"].append(made | change)
    found = rules.faults(files)
    if want is None:
        assert found == []
        named = any("T1562.001 is now" in note for note in rules.notes(files))
        assert named == (change["label"] == ["T1562.001"])
    else:
        assert any(want in fault for fault in found), found


def test_another_repos_labels_file_is_checked_beside_these() -> None:
    """A macOS labels file stays in its own repo and takes the same schema."""
    made = {"id": "made-up", "source": "macos-key", "key": "made_up", "label": []}
    assert rules.faults(FILES, {"x.json": {"format": 1, "rules": [made]}}) == []
    for file in (
        {"format": 2, "rules": []},
        {"format": 1, "rules": [made | {"key": "a b"}]},
        {"format": 1, "rules": [made, made | {"id": "other"}]},
        {"format": 1, "rules": [WINDOWS]},
    ):
        assert rules.faults(FILES, {"x.json": file}), file


def test_the_report_puts_lost_collection_first_and_asks_why() -> None:
    """A removed, narrowed or raised query needs its reason, and a wider one doesn't."""
    extra = {"channel": "System", "xpath": "*[System[(EventID=1)]]"}

    def after(edit: Callable[[dict], object]) -> tuple[str, list[str]]:
        files = copy.deepcopy(FILES)
        collect = files["rules/collect/windows.json"]["rules"]
        edit(next(rule for rule in collect if rule["id"] == "win-sysmon"))
        return rules.report(FILES, files)

    def narrower(rule: dict) -> None:
        rule["select"][0]["xpath"] = "*[System]"

    # (the change, whether it can lose events, or None where a host does the same)
    edits: tuple[tuple[Callable[[dict], object], bool | None], ...] = (
        (lambda rule: rule.update(id="another"), True),
        (lambda rule: rule.update(collect="high"), True),
        (lambda rule: rule.update(collect="dc"), True),
        (lambda rule: rule.update(suppress=[extra]), True),
        (narrower, True),
        (lambda rule: rule.update(collect="low"), False),
        (lambda rule: rule["select"].append(extra), False),
        (lambda rule: rule.update(why="Other words."), None),
    )
    for edit, loses in edits:
        text, cut = after(edit)
        assert cut == (["win-sysmon"] if loses else []), text
        assert ("No rule changes" in text) == (loses is None), text
        assert text.startswith("## Collection removed") == bool(loses), text
    text, cut = after(narrower)
    assert "before: `select Microsoft-Windows-Sysmon/Operational: *`" in text
    for body, passes in (
        ("", False),
        ("collect win-sysmon:", False),
        ("collect win-dns-client: a reason", False),
        ("Text.\n- collect win-sysmon: it moved", True),
    ):
        assert (rules.change_faults(FILES, FILES, cut, body) == []) == passes, body

    was = with_drops()
    now = with_drops(windows=changed(WINDOWS, event_ids=[5156, 5157]))
    text, cut = rules.report(was, now)
    assert text.startswith("## Noise drops added or changed")
    assert "Hides: Nothing. Share: 2.0% of the records" in text
    assert cut == []
    assert rules.change_faults(was, now, cut, "") == [
        "test-windows: what it drops has changed, so its `rev` goes up"
    ]


class Repo:
    """What GitHub answers for a repo with a release, and a main one commit on from it."""

    PINNED, RELEASE, MAIN, SIDE = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
    ORDER = (PINNED, RELEASE, MAIN)

    def __init__(self, files: dict) -> None:
        self.files = {name: json.dumps(file).encode() for name, file in files.items()}

    def compare(self, base: str, head: str) -> dict:
        """Return how two commits stand, as GitHub puts it."""
        names = {"main": self.MAIN, "v1.2.3": self.RELEASE}
        base, head = names.get(base, base), names.get(head, head)
        if self.SIDE in (base, head):
            return {"status": "diverged", "ahead_by": 1}
        ahead = self.ORDER.index(head) - self.ORDER.index(base)
        status = "ahead" if ahead > 0 else "behind" if ahead else "identical"
        return {"status": status, "ahead_by": max(ahead, 0)}

    def __call__(self, url: str) -> bytes:
        """Return the answer to a URL."""
        _, api, path = url.partition("https://api.github.com/repos/own/repo/")
        if not api:
            return self.files[url.split("/", 6)[-1]]
        if path == "releases/latest":
            return b'{"tag_name": "v1.2.3"}'
        if path == "commits/v1.2.3":
            return json.dumps({"sha": self.RELEASE}).encode()
        base, head = path.removeprefix("compare/").split("...")
        return json.dumps(self.compare(base, head)).encode()


def shared(folder: Path, **pin: object) -> Path:
    """Write a copy of the rules files with its pin, as another repo has them."""
    bodies = {name: json.dumps(file).encode() for name, file in FILES.items()}
    for name, body in bodies.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(body)
    path = folder / "pin.json"
    held = {
        "from": "own/repo",
        "version": "v1.2.2",
        "commit": Repo.PINNED,
        "hold": [],
        "files": {name: shared_files.digest(body) for name, body in bodies.items()},
    }
    path.write_text(json.dumps(held | pin), encoding="utf-8")
    return path


def test_a_copy_is_held_to_its_pin(tmp_path: Path) -> None:
    """An edited or missing copy fails, and so does a held collection."""
    path = shared(tmp_path)
    assert list(shared_files.pin_faults(path)) == []
    copied = tmp_path / NOISE["windows"]
    copied.write_bytes(copied.read_bytes() + b"\n")
    assert "differs from own/repo v1.2.2" in next(shared_files.pin_faults(path))
    copied.unlink()
    assert "is missing" in next(shared_files.pin_faults(path))
    path = shared(tmp_path, hold=["win-sysmon", "test-windows"])
    held = list(shared_files.pin_faults(path))
    assert len(held) == 1
    assert "win-sysmon collects events" in held[0]
    for bad in (
        {"files": {"../x": ""}},
        {"files": {"/etc/x": ""}},
        {"from": "own/repo/../other"},
        {"commit": "main"},
        {"more": 1},
    ):
        with pytest.raises(ValueError, match="pin"):
            list(shared_files.pin_faults(shared(tmp_path, **bad)))


def test_an_update_takes_the_newest_release_or_a_commit_on_main(tmp_path: Path) -> None:
    """The copies, their hashes and the commit move together, and the text says how."""
    new = with_drops()
    collect = new["rules/collect/windows.json"]["rules"]
    collect[:] = [rule for rule in collect if rule["id"] != "win-emet"]
    get = Repo(new)
    for commit, version in (
        (None, "v1.2.3"),
        (Repo.RELEASE, "v1.2.3"),
        (Repo.MAIN, "v1.2.3+1"),
    ):
        path = shared(tmp_path, hold=["test-windows", "long-gone"])
        text = shared_files.update(path, commit, get)
        assert text is not None
        for part in (
            f"own/repo v1.2.2 to {version}: ",
            "`win-emet` (removed)",
            "says why each one goes",
            "- `test-windows`\n- `long-gone`, which is gone",
            f"- `{NOISE['macos']}`",
        ):
            assert part in text, text
        pin = shared_files.read_pin(path)
        assert (pin["version"], pin["commit"]) == (version, commit or Repo.RELEASE)
        assert list(shared_files.pin_faults(path)) == []
        assert shared_files.update(path, commit, get) is None, "nothing left to move"

    ahead = shared(tmp_path, commit=Repo.MAIN)
    assert shared_files.update(ahead, None, get) is None, (
        "the release is behind the pin"
    )
    with pytest.raises(ValueError, match="not on own/repo's main"):
        shared_files.update(ahead, Repo.SIDE, get)
    with pytest.raises(ValueError, match="not a whole commit id"):
        shared_files.update(ahead, "main", get)
    broken = copy.deepcopy(FILES)
    broken[NOISE["macos"]]["format"] = 2
    with pytest.raises(ValueError, match="may need their update first"):
        shared_files.update(shared(tmp_path), None, Repo(broken))


if __name__ == "__main__":
    sys.exit(pytest.main(["-q", __file__]))
