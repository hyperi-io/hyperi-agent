# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0", "jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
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
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from urllib.parse import unquote

import pytest
import shared_files
import wef_lists

import rules

FILES = rules.load(rules.ROOT)
NOISE = {name: f"rules/noise/{name}.json" for name in ("windows", "macos")}
SAMPLES = {name: f"rules/samples/{name}.json" for name in ("windows", "macos")}
SID = "S-1-5-18"
GROUP = "S-1-5-32-555"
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
        {"field": "formatString", "equals": "Checked %s for %d"},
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
    "formatString": "Checked %s for %d",
}
FIXED = WINDOWS["match"][0]
PATH, WORDS = MACOS["match"]
# A collection of the tests' own, as any shipped one may go.
COLLECT = {
    "id": "test-collect",
    "query_id": 9999,
    "collect": ["medium"],
    "urgent": True,
    "select": [{"channel": "Test/Operational", "xpath": "*"}],
    "suppress": [
        {"channel": "Test/Operational", "xpath": "*[a]", "why": "x", "hides": "x"}
    ],
    "why": "Made up.",
}


def with_collect() -> dict:
    """Return the repo's files with the tests' own collection."""
    files = copy.deepcopy(FILES)
    files["rules/collect/windows.json"]["rules"].append(copy.deepcopy(COLLECT))
    return files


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
    written = wef_lists.lists(
        FILES["rules/collect/windows.json"]["rules"],
        FILES["rules/profiles/services.json"]["services"],
    )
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
        ({"id": FILES["rules/collect/windows.json"]["rules"][0]["id"]}, "have this id"),
        ({"rev": 1.0}, NO_FORM),
        ({"event_ids": [5156.0]}, NO_FORM),
        ({"why": "a\n"}, NO_FORM),
        (
            {"measured": [{"on": "a", "of": "b", "records": 0.009, "bytes": 0.0}]},
            "under 1%",
        ),
        (match({"field": "NoField", "equals": "x"}), "has no NoField"),
        (match(FIXED), "nothing narrows it"),
        (match(FIXED, FIXED), "nothing narrows it"),
        (match(FIXED, FIXED | {"field": "TargetUserSid"}), "nothing narrows it"),
        (
            match(FIXED, {"field": "SubjectUserName", "equals": "HOST$"}),
            "nothing narrows it",
        ),
        (
            match(FIXED, {"field": "TargetUserName", "equals": "SYSTEM"}),
            "nothing narrows it",
        ),
        (match(FIXED, *WINDOWS["match"][1:2] * 2), "two lines test ServiceName"),
        (
            match(
                {"field": "TargetUserSid", "equals": GROUP},
                {"field": "TargetUserName", "equals": "Remote Desktop Users"},
            )
            | {"event_ids": [4732]},
            "can't choose",
        ),
        (
            match(FIXED | {"field": "UserID"}, *WINDOWS["match"][1:])
            | {"channel": "Application"},
            "can't choose",
        ),
        (service(equals="x", **{"not": True}), "nothing narrows it"),
        (match(FIXED | {"not": True}, *WINDOWS["match"][1:]), "can't choose"),
        ({"channel": "Application"}, "can't choose"),
        (
            match(FIXED | {"equals": "s-1-0-0"}, {"field": "IpAddress", "equals": "-"})
            | {"event_ids": [4625]},
            "can't choose",
        ),
        (
            match(
                {"field": "TargetUserSid", "equals": ["S-1-5-18", "S-1-5-7"]},
                {"field": "IpAddress", "equals": "-"},
            )
            | {"event_ids": [4624]},
            "can't choose",
        ),
        ({"channel": "Microsoft-Windows-Sysmon/Operational"}, "Sysmon's own config"),
        (service(prefix="x"), "`equals` alone"),
        (service(equals='a"b'), "double quote"),
        (service(equals=[str(n) for n in range(19)]), "over 20 values and event ids"),
        (match(FIXED, {"field": "ProcessName", "equals": "C:\\a.exe"}), "a program"),
        ({"event_ids": [4688]}, "exact command line"),
        ({"event_ids": [4688], "channel": "SECURITY"}, "exact command line"),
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
        (match(PATH, {"field": "eventMessage", "prefix": "a "}), "no whole word"),
        (match(PATH, {"field": "eventMessage", "prefix": "Err"}), "no whole word"),
        (
            match(
                PATH,
                {"field": "subsystem", "equals": "com.apple.x"},
                WORDS | {"not": True},
            ),
            "no line tests the message",
        ),
        (
            match(PATH, {"field": "eventMessage", "prefix": "a %s"}),
            "before the first %",
        ),
        (match(PATH, {"field": "formatString", "prefix": "a"}), "`equals` alone"),
        (
            match(PATH, {"field": "eventMessage", "suffix": "not found"}),
            "`prefix` alone",
        ),
        (match(PATH, WORDS | {"equals": "%{public}s %-10.3ld"}), "no words of its own"),
        (match(PATH, WORDS | {"equals": "Checked %s"}), "no words of its own"),
        (
            match(PATH, WORDS | {"equals": "%1${public}s %2${private}@"}),
            "no words of its own",
        ),
        (
            match(PATH, WORDS | {"equals": "%'llu %'llu 100%%done"}),
            "no words of its own",
        ),
        (match(PATH, WORDS | {"equals": "ab%@c de%@f"}), "no words of its own"),
        (
            match(PATH, WORDS | {"equals": "%luh%lum%lus %luMB%luKB"}),
            "no words of its own",
        ),
        (
            match(PATH, WORDS | {"equals": ["Checked %s for %d", "%s"]}),
            "no words of its own",
        ),
        (match(PATH | {"equals": "/usr/local/bin/x"}, WORDS), "can't choose"),
        (match(PATH | {"equals": "/usr/libexec/../local/x"}, WORDS), "can't choose"),
        (match(PATH | {"equals": "/System/Volumes/Data/x"}, WORDS), "can't choose"),
        (match(PATH | {"equals": "/usr/libexec/cups/x"}, WORDS), "can't choose"),
        (match(PATH, PATH), "nothing narrows it"),
        (match(PATH, WORDS, WORDS), "two lines test formatString"),
        (
            match(
                PATH, WORDS | {"equals": [f"{n} a {'xyz ' * 250}" for n in range(500)]}
            ),
            "a query of over",
        ),
        (match(PATH | {"field": "senderImagePath"}, WORDS), "can't choose"),
        (match(WORDS), "can't choose"),
        (match(PATH | {"equals": "/usr/bin/security"}, WORDS), "can't choose"),
        (
            match(PATH, {"field": "subsystem", "equals": "com.apple.securityd"}),
            "no line tests the message",
        ),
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
        (lambda f: f[windows]["tests"][1].update(record={}), "a close one it keeps"),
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


@pytest.mark.parametrize(
    ("change", "want"),
    [
        ({"event_id": "4625"}, "a number as its event_id"),
        ({"event_id": None}, "a number as its event_id"),
        ({"event_id": True}, "a number as its event_id"),
        ({"SubjectUserSID": SID}, "has no SubjectUserSID"),
    ],
)
def test_a_stored_record_no_rule_could_read_fails(change: dict, want: str) -> None:
    """An attack record with a slip would match no drop, and prove each one safe."""
    files = copy.deepcopy(FILES)
    record = files[SAMPLES["windows"]]["attacks"][0]["record"]
    record |= change
    found = rules.faults(files)
    assert len(found) == 1, found
    assert want in found[0]
    record.clear()
    (found,) = rules.faults(files)
    assert "no channel or process" in found


def test_a_file_the_agent_would_refuse_or_never_read_fails() -> None:
    """The checks take no form of JSON the agent's reader doesn't, and no file it doesn't open."""
    collect, fields = "rules/collect/macos.json", "rules/fields.json"
    no_place = {"windows-event": {"X": {"element": "System", "test": "X"}}}
    other = {"element": "EventData", "test": 'Data[@Name="Y"]{}'}
    for name, change, want in (
        (collect, {"rules": []}, "it collects nothing"),
        (collect, {"format": 1.0}, "format"),
        (collect, {"format": True}, "format"),
        (fields, FILES[fields] | no_place, "a test of itself"),
        (fields, FILES[fields] | {"windows-event": {"X": other}}, "a test of itself"),
        ("rules/noise/linux.json", {"format": 1, "rules": []}, "nothing reads"),
        ("rules/collect/extra.json", FILES[collect], "nothing reads"),
        ("rules/profiles/extra.json", {}, "nothing reads"),
    ):
        found = rules.faults(FILES | {name: FILES.get(name, {}) | change})
        assert any(want in fault for fault in found), (name, change, found)
    for text in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": -0}'):
        with pytest.raises(ValueError, match=r"twice|not JSON"):
            rules.parse(text)


def test_a_missing_field_matches_no_line() -> None:
    """A `not` line needs its field there, with something in it, and every value to miss."""
    fields = FILES["rules/fields.json"]["windows-event"]
    for record, taken in (
        (TAKEN, True),
        (IN_WINDOWS, False),
        (TAKEN | {"ObjectName": ""}, False),
        (TAKEN | {"channel": "security"}, True),
        (TAKEN | {"ObjectName": "KEPT"}, False),
        (TAKEN | {"ServiceName": "three"}, False),
        (TAKEN | {"channel": "System"}, False),
        (TAKEN | {"event_id": 5157}, False),
    ):
        assert rules.holds(WINDOWS, record, fields) == taken, record


@pytest.mark.parametrize(
    ("how", "taken"),
    [
        ("equals", ["one"]),
        ("prefix", ["one", "one two"]),
        ("suffix", ["one", "two one"]),
        ("contains", ["one", "one two", "two one", "two one two"]),
    ],
)
def test_part_of_a_field_matches_where_it_should(how: str, taken: list[str]) -> None:
    """Each comparison takes its own place in the text and no other."""
    fields = FILES["rules/fields.json"]["windows-event"]
    drop = {"match": [{"field": "ServiceName", how: "one"}]}
    texts = ("one", "one two", "two one", "two one two", "two", "")
    held = [text for text in texts if rules.holds(drop, {"ServiceName": text}, fields)]
    assert held == taken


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
        {"format": 1, "rules": [made | {"key": "made_up\n"}]},
        {"format": 1, "rules": [made | {"key": "T1053.003_x"}]},
        {"format": 1, "rules": [made | {"key": "T1053-x"}]},
        {"format": 1, "rules": [made | {"key": "syslog"}]},
        {"format": 1, "rules": [made | {"literal": False}]},
        {"format": 1, "rules": [made | {"source": "audit-key"}]},
    ):
        assert rules.faults(FILES, {"x.json": file}), file
    retired = {"format": 1, "rules": [made | {"label": ["T1562.001"]}]}
    assert any("T1562.001 is now" in n for n in rules.notes(FILES, {"x.json": retired}))


def test_a_reason_that_would_end_an_xml_comment_fails() -> None:
    """The integrations write each reason in a query list's comments, a part's as well."""
    for part, key in ((None, "why"), (0, "why"), (0, "hides")):
        files = with_collect()
        rule = files["rules/collect/windows.json"]["rules"][-1]
        (rule if part is None else rule["suppress"][part])[key] = "a -- b"
        (found,) = rules.faults(files)
        assert f"`--` in `{key}` ends an XML comment" in found


@pytest.mark.parametrize("part", ["select", "suppress"])
def test_a_query_with_too_many_ands_fails(part: str) -> None:
    """Windows gives one no error and returns every event of its channel."""
    for ands, is_told in ((7, False), (8, True)):
        files = with_collect()
        rule = files["rules/collect/windows.json"]["rules"][-1]
        rule[part][0]["xpath"] = " and ".join(["*[a]"] * (ands + 1))
        found = rules.faults(files)
        assert ["`and`s in one query" in one for one in found] == [True] * is_told, ands


def test_each_security_event_has_one_audit_subcategory() -> None:
    """A query for an event that no subcategory is known to write could stay empty."""

    def table(edit: Callable[[dict], object]) -> list[str]:
        files = with_collect()
        edit(files["rules/windows-audit.json"]["subcategories"][0])
        return rules.faults(files)

    assert table(lambda row: None) == []
    # (the change to the first row, what the check says of it)
    edits: tuple[tuple[Callable[[dict], object], str], ...] = (
        (lambda row: row.update(success=[1]), "no query selects event 1"),
        (lambda row: row.update(success=[70000]), "subcategories/0/success/0"),
        (lambda row: row.update(id="9215"), "9215 has two rows"),
        (lambda row: row.update(name="Logon"), "Logon has two rows"),
        (lambda row: row.update(providers=["Nobody"]), "no query selects Nobody"),
        (lambda row: row.update(id="0CCE"), ""),
        (lambda row: row.update(id="x"), "subcategories/0/id"),
    )
    for edit, told in edits:
        found = table(edit)
        assert any(told in one for one in found) if told else found == [], found
    files = with_collect()
    rule = files["rules/collect/windows.json"]["rules"][-1]
    span = "*[System[(EventID >= 9000 and EventID <= 9001)]]"
    # (what a query selects, what the check says of it)
    for xpath, told in (
        (span, ["has event 9000, which a query", "has event 9001, which a query"]),
        ("*[System[Provider[@Name='Nobody']]]", [f"what {rule['id']} selects"]),
        ("*", [f"what {rule['id']} selects"]),
        ("*[System[(EventID >= 9000)]]", ["tests an event id by more than"]),
    ):
        rule["select"] = [{"channel": "security", "xpath": xpath}]
        found = rules.faults(files)
        assert len(found) == len(told), found
        for one, part in zip(found, told, strict=True):
            assert part in one, found
    del files["rules/windows-audit.json"]
    assert rules.faults(files) == [
        "rules/windows-audit.json: missing, and rules/collect/windows.json needs it"
    ]


def test_the_report_puts_lost_collection_first_and_asks_why() -> None:
    """A removed, narrowed or raised query needs its reason, and a wider one doesn't."""
    extra = {"channel": "System", "xpath": "*[System[(EventID=1)]]"}

    def after(edit: Callable[[dict], object]) -> tuple[str, list[str]]:
        files = with_collect()
        edit(files["rules/collect/windows.json"]["rules"][-1])
        return rules.report(with_collect(), files)

    def narrower(rule: dict) -> None:
        rule["select"][0]["xpath"] = "*[System]"

    # (the change, whether it can lose events, or None where a host does the same)
    edits: tuple[tuple[Callable[[dict], object], bool | None], ...] = (
        (lambda rule: rule.update(id="another"), True),
        (lambda rule: rule.update(collect="high"), True),
        (lambda rule: rule.update(collect="dc"), True),
        (lambda rule: rule["suppress"].append(extra), True),
        (narrower, True),
        (lambda rule: rule.pop("suppress"), False),
        (lambda rule: rule.pop("urgent"), False),
        (lambda rule: rule.update(collect=["high", "web"]), True),
        (lambda rule: rule.update(without="sysmon"), True),
        (lambda rule: rule.update(collect="low"), False),
        (lambda rule: rule.update(collect=["web", "medium"]), False),
        (lambda rule: rule["select"].append(extra), False),
        (lambda rule: rule.update(why="Other words."), None),
    )
    for edit, loses in edits:
        text, cut = after(edit)
        assert cut == (["test-collect"] if loses else []), text
        assert ("No rule changes" in text) == (loses is None), text
        assert text.startswith("## Collection removed") == bool(loses), text
    text, cut = after(narrower)
    assert "before: `select Test/Operational: *`" in text
    for body, passes in (
        ("", False),
        ("collect test-collect:", False),
        ("collect test-other: a reason", False),
        ("Text.\n- collect test-collect: it moved", True),
        ("Text.\n- collect test-collect - it moved", True),
    ):
        assert (rules.change_faults(FILES, FILES, cut, body) == []) == passes, body

    literal = copy.deepcopy(FILES)
    keys = literal["rules/labels/linux.json"]["rules"]
    next(r for r in keys if "key" in r and "literal" not in r)["literal"] = True
    assert "literal True" in rules.report(FILES, literal)[0]

    was = with_drops()
    now = with_drops(windows=changed(WINDOWS, event_ids=[5156, 5157]))
    text, cut = rules.report(was, now)
    assert text.startswith("## Noise drops added or changed")
    assert "Hides: Nothing. Share: 2.0% of the records" in text
    assert cut == []
    assert rules.change_faults(was, now, cut, "") == [
        "test-windows: what it drops has changed, so its `rev` goes up"
    ]


def test_a_service_or_audit_outcome_that_reaches_less_needs_a_reason() -> None:
    """No collect rule changes with these, so the rules alone would let them by."""

    def service(files: dict, one: str) -> dict:
        return next(s for s in files[rules.SERVICES]["services"] if s["id"] == one)

    def on(files: dict, one: str = "dnsmasq") -> dict:
        return service(files, one)["on"]["linux"]

    def audit(files: dict, name: str) -> dict:
        rows = files[rules.AUDIT]["subcategories"]
        return next(row for row in rows if row["name"] == name)

    def drop_service(files: dict) -> None:
        files[rules.SERVICES]["services"].remove(service(files, "nginx"))

    def drop_row(files: dict) -> None:
        rows = files[rules.AUDIT]["subcategories"]
        rows.remove(audit(files, "Removable Storage"))

    def add_secret(files: dict) -> None:
        on(files, "varnish")["secrets"].append("/new")
        on(files, "varnish")["readers"]["/new"] = ["/bin/a"]

    def always(files: dict) -> None:
        audit(files, "Process Creation").update(success=[], always=[4688])

    shares = {"runs_in": ["host"], "starts_programs_if": {"files": ["/a"], "line": "b"}}
    # (the change, the id that needs a reason, whether the change back needs one)
    edits: tuple[tuple[Callable[[dict], object], str | None, bool], ...] = (
        (drop_service, "nginx", False),
        (lambda f: service(f, "nginx")["overlays"].remove("proxy"), "nginx", False),
        (lambda f: service(f, "nginx")["on"].pop("windows"), "nginx", False),
        (lambda f: on(f, "nginx")["config"].pop(), "nginx", False),
        (lambda f: on(f, "nginx")["accounts"].pop(), "nginx", False),
        (lambda f: on(f, "nginx")["runs_in"].remove("container"), "nginx", False),
        (lambda f: service(f, "nginx").update(by_name_only=True), "nginx", False),
        (lambda f: on(f)["starts_programs_if"]["files"].append("/a"), "dnsmasq", False),
        (lambda f: on(f)["starts_programs_if"].update(line="x"), "dnsmasq", True),
        (lambda f: on(f)["starts_programs_if"]["files"].reverse(), None, False),
        (
            lambda f: on(f, "varnish")["readers"]["/etc/varnish/secret"].append("/a"),
            "varnish",
            False,
        ),
        (add_secret, None, True),
        (lambda f: service(f, "mssql")["on"].update(linux=shares), None, True),
        (drop_row, "audit-success", False),
        (
            lambda f: audit(f, "Account Lockout")["failure"].clear(),
            "audit-failure",
            False,
        ),
        (lambda f: audit(f, "File System").update(id="0CCE"), "audit-success", True),
        (always, "audit-success", False),
    )
    for edit, lost, is_lost_back in edits:
        files = copy.deepcopy(FILES)
        edit(files)
        text, cut = rules.report(FILES, files)
        assert cut == ([lost] if lost else []), text
        assert text.startswith("## Collection removed") == bool(lost), text
        assert bool(rules.report(files, FILES)[1]) == is_lost_back, text
    files = copy.deepcopy(FILES)
    on(files, "varnish")["readers"]["/etc/varnish/secret"].append("/bin/a")
    told = "`leaves out linux reads of /etc/varnish/secret by /bin/a`"
    assert told in rules.report(FILES, files)[0]
    service(files := copy.deepcopy(FILES), "nginx")["name"] = "Another"
    assert "No rule changes" in rules.report(FILES, files)[0]
    # A copy for one OS isn't asked about another's, and one can lack either file.
    service(files, "nginx")["on"].pop("windows")
    on(files).pop("config")
    linux = {name: file for name, file in files.items() if "windows" not in name}
    linux = {name: file for name, file in linux.items() if "macos" not in name}
    assert rules.report(FILES, linux)[1][-1:] == ["dnsmasq"]
    assert "nginx" not in rules.report(FILES, linux)[1]
    # A service new to an OS loses nothing there, by name alone or not.
    before = {
        name: FILES[name] for name in (rules.SERVICES, "rules/collect/windows.json")
    }
    service(after := copy.deepcopy(before), "dnsmasq")["on"]["windows"] = shares
    service(after, "dnsmasq").update(by_name_only=True, overlays=[])
    assert rules.report(before, after)[1] == []
    bare = {name: f for name, f in FILES.items() if name != rules.SERVICES}
    assert rules.report(bare, FILES)[1] == []


class Repo:
    """What GitHub answers for a repo with a release, and a main one commit on from it."""

    PINNED, RELEASE, MAIN, SIDE = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
    TAG = "e" * 40
    ORDER = (PINNED, RELEASE, MAIN)

    def __init__(self, files: dict) -> None:
        self.files = copied(files)
        self.modes: dict[str, str] = {}
        self.is_cut = False

    def compare(self, base: str, head: str) -> dict:
        """Return how two commits stand, as GitHub puts it."""
        names = {"main": self.MAIN, "v1.2.3": self.RELEASE, "v1.2.2": self.PINNED}
        base, head = names.get(base, base), names.get(head, head)
        if self.SIDE in (base, head):
            return {"status": "diverged", "ahead_by": 1}
        ahead = self.ORDER.index(head) - self.ORDER.index(base)
        status = "ahead" if ahead > 0 else "behind" if ahead else "identical"
        return {"status": status, "ahead_by": max(ahead, 0)}

    def __call__(self, url: str) -> bytes:
        """Return the answer to a URL."""
        _, api, path = url.partition(
            "https://api.github.com/repos/hyperi-io/hyperi-agent/"
        )
        if not api:
            *_, commit, name = url.split("/", 6)
            assert commit in self.ORDER, "a file is read by commit"
            assert not set(name) & set(" #?"), "the name is quoted"
            return self.files[unquote(name)]
        answers = {
            "releases/latest": {"tag_name": "v1.2.3"},
            "git/ref/tags/v1.2.3": {"object": {"type": "tag", "sha": self.TAG}},
            f"git/tags/{self.TAG}": {"object": {"type": "commit", "sha": self.RELEASE}},
            "git/ref/tags/v1.2.2": {"object": {"type": "commit", "sha": self.PINNED}},
        }
        if path in answers:
            return json.dumps(answers[path]).encode()
        if path.startswith("git/trees/"):
            rows = [{"path": "compliance/cases", "type": "tree", "mode": "040000"}]
            rows += [
                {"path": name, "type": "blob", "mode": self.modes.get(name, "100644")}
                for name in self.files
            ]
            return json.dumps({"tree": rows, "truncated": self.is_cut}).encode()
        base, head = path.removeprefix("compare/").split("...")
        return json.dumps(self.compare(base, head)).encode()


def copied(files: dict) -> dict[str, bytes]:
    """Return what a copy holds: the rules files, and the scripts that check them."""
    scripts = {
        f"scripts/{name}.py": (rules.ROOT / "scripts" / f"{name}.py").read_bytes()
        for name in ("rules", "shared_files", "web")
    }
    return scripts | {name: json.dumps(file).encode() for name, file in files.items()}


def shared(folder: Path, **pin: object) -> Path:
    """Write a copy of the rules files with its pin, as another repo has them."""
    bodies = copied(with_collect())
    for name, body in bodies.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(body)
    path = folder / "pin.json"
    held = {
        "from": "hyperi-io/hyperi-agent",
        "version": "v1.2.2",
        "commit": Repo.PINNED,
        "hold": [],
        "files": {name: shared_files.digest(body) for name, body in bodies.items()},
    }
    path.write_text(json.dumps(held | pin), encoding="utf-8")
    return path


def test_a_copy_is_held_to_its_pin(tmp_path: Path) -> None:
    """An edited, missing or unlisted copy fails, and so does a held collection."""
    path = shared(tmp_path)
    assert list(shared_files.pin_faults(path)) == []
    assert list(shared_files.pin_faults(rules.ROOT / "attack/pin.json")) == []
    copied = tmp_path / NOISE["windows"]
    copied.write_bytes(copied.read_bytes() + b"\n")
    assert "differs from hyperi-io/hyperi-agent v1.2.2" in next(
        shared_files.pin_faults(path)
    )
    copied.unlink()
    assert "is missing" in next(shared_files.pin_faults(path))
    path = shared(tmp_path, hold=["test-collect", "test-windows"])
    held = list(shared_files.pin_faults(path))
    assert len(held) == 1
    assert "test-collect collects events" in held[0]
    (tmp_path / "README.md").write_text("x", encoding="utf-8")
    (tmp_path / "rules/noise/extra.json").write_text("{}", encoding="utf-8")
    (unlisted, _) = shared_files.pin_faults(path)
    assert "extra.json isn't in" in unlisted
    (tmp_path / "rules/noise/extra.json").unlink()
    for bad in (
        {"files": {"../x": ""}},
        {"files": {"/etc/x": ""}},
        {"from": "someone/hyperi-agent"},
        {"commit": "main"},
        {"version": "main"},
        {"more": 1},
    ):
        with pytest.raises(ValueError, match="pin"):
            list(shared_files.pin_faults(shared(tmp_path, **bad)))


def test_the_workflow_a_repo_runs_is_the_pinned_one(tmp_path: Path) -> None:
    """One that was edited, left behind by an update or taken out fails."""
    body = (rules.ROOT / shared_files.WORKFLOW).read_bytes()
    files = {shared_files.WORKFLOW: shared_files.digest(body)}
    path = shared(tmp_path / "shared", files=files)
    shutil.rmtree(tmp_path / "shared/rules")
    pinned = tmp_path / "shared" / shared_files.WORKFLOW
    runs = tmp_path / shared_files.RUNS
    for file in (pinned, runs):
        file.parent.mkdir(parents=True)
        file.write_bytes(body)
    found = [one for one in shared_files.pin_faults(path) if "over it" in one]
    assert found == []
    runs.write_bytes(body + b"\n")
    assert [one for one in shared_files.pin_faults(path) if "over it" in one]
    runs.unlink()
    assert [one for one in shared_files.pin_faults(path) if "over it" in one]
    runs.write_bytes(body)
    path = shared(tmp_path / "shared")
    assert [one for one in shared_files.pin_faults(path) if "held to nothing" in one]


def test_a_pins_commit_is_the_one_its_release_points_at(tmp_path: Path) -> None:
    """A fork's commit, another release's or an edited file with its hash fails."""
    get = Repo(with_collect())
    edited = {**copied(with_collect()), NOISE["windows"]: b"{}"}
    hashes = {name: shared_files.digest(body) for name, body in edited.items()}
    for pin, want in (
        ({}, None),
        ({"version": "v1.2.3", "commit": Repo.RELEASE}, None),
        ({"version": "v1.2.3+1", "commit": Repo.MAIN}, None),
        ({"commit": Repo.SIDE}, f"v1.2.2 is {Repo.PINNED}"),
        ({"commit": Repo.RELEASE}, f"v1.2.2 is {Repo.PINNED}"),
        ({"version": "v1.2.3+2", "commit": Repo.MAIN}, "is not 2 past v1.2.3"),
        ({"version": "v1.2.3+1", "commit": Repo.SIDE}, "is not 1 past v1.2.3"),
        ({"files": hashes}, "is not the file hyperi-io/hyperi-agent has"),
    ):
        path = shared(tmp_path, **pin)
        found = list(shared_files.upstream_faults(path, get))
        assert len(found) == (want is not None), (pin, found)
        assert want is None or want in found[0], (pin, found)


def test_an_update_takes_the_newest_release_or_a_commit_on_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The copies, their hashes and the commit move together, and the text says how."""
    get = Repo(with_drops())
    for commit, version in (
        (None, "v1.2.3"),
        (Repo.RELEASE, "v1.2.3"),
        (Repo.MAIN, "v1.2.3+1"),
    ):
        path = shared(tmp_path, hold=["test-windows", "long-gone"])
        (tmp_path / NOISE["macos"]).chmod(0o444)
        # A person may run it from inside the folder it replaces.
        with monkeypatch.context() as inside:
            inside.chdir(tmp_path)
            text = shared_files.update(Path(path.name), commit, get)
        assert text is not None
        for part in (
            f"hyperi-io/hyperi-agent v1.2.2 to {version}: ",
            "`test-collect` (removed)",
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
    with pytest.raises(ValueError, match="not on hyperi-io/hyperi-agent's main"):
        shared_files.update(ahead, Repo.SIDE, get)
    with pytest.raises(ValueError, match="not a whole commit id"):
        shared_files.update(ahead, "main", get)
    for older in (Repo.PINNED, Repo.RELEASE):
        with pytest.raises(ValueError, match="is older than the pin"):
            shared_files.update(ahead, older, get)


def test_a_folder_is_copied_whole(tmp_path: Path) -> None:
    """A file added, changed or gone in the folder is in the copy, and one left out fails."""
    cases = {f"compliance/cases/{name}.json": name.encode() for name in "abc"}
    (a, b, c) = cases
    get = Repo(with_collect())
    get.files |= {a: b"changed", c: cases[c], "compliance/cases.md": b"beside it"}
    held = copied(with_collect()) | {a: cases[a], b: cases[b]}
    hashes = {name: shared_files.digest(body) for name, body in held.items()}
    path = shared(tmp_path, files=hashes, folders=["compliance/cases"])
    write = {name: held[name] for name in (a, b)}
    shared_files.write(tmp_path, write)
    assert list(shared_files.pin_faults(path)) == []
    with pytest.raises(ValueError, match="compliance/cases has no file at"):
        list(shared_files.upstream_faults(path, Repo(with_collect())))

    text = shared_files.update(path, None, get)
    assert text is not None
    assert f"- `{a}`\n- `{c}`, which is new\n- `{b}`, which is gone\n" in text
    pin = shared_files.read_pin(path)
    assert {a, c} == {name for name in pin["files"] if name.startswith("compliance")}
    assert not (tmp_path / b).exists()
    assert list(shared_files.pin_faults(path)) == []
    assert list(shared_files.upstream_faults(path, get)) == []
    assert shared_files.update(path, None, get) is None

    get.files[b] = cases[b]
    (left_out,) = shared_files.upstream_faults(path, get)
    assert f"only hyperi-io/hyperi-agent has {b}" in left_out
    for mode in ("120000", "100755"):
        get.modes[b] = mode
        with pytest.raises(ValueError, match="not a plain file"):
            shared_files.update(path, Repo.MAIN, get)
    get.is_cut = True
    with pytest.raises(ValueError, match="only part"):
        shared_files.update(path, Repo.MAIN, get)
    for bad in ("../x", "./compliance/cases", "compliance//cases", "."):
        with pytest.raises(ValueError, match="outside"):
            list(shared_files.pin_faults(shared(tmp_path, folders=[bad])))


def test_a_named_file_that_is_gone_leaves_the_copy(tmp_path: Path) -> None:
    """It fails no update, which says so, and a pin that names it at that commit is wrong."""
    page = "compliance/old.json"
    held = copied(with_collect()) | {page: b"{}"}
    hashes = {name: shared_files.digest(body) for name, body in held.items()}
    path = shared(tmp_path, files=hashes)
    shared_files.write(tmp_path, {page: b"{}"})
    get = Repo(with_collect())
    (wrong,) = shared_files.upstream_faults(path, get)
    assert f"only the pin has {page}" in wrong
    text = shared_files.update(path, None, get)
    assert text is not None
    assert f"- `{page}`, which is gone\n" in text
    assert page not in shared_files.read_pin(path)["files"]
    assert not (tmp_path / page).exists()
    assert list(shared_files.pin_faults(path)) == []
    assert list(shared_files.upstream_faults(path, get)) == []

    get.is_cut = True
    with pytest.raises(ValueError, match="only part"):
        shared_files.update(shared(tmp_path, files=hashes), None, get)
    get.is_cut = False
    misspelled = shared(tmp_path, files=hashes | {"rules/noise/window.json": ""})
    with pytest.raises(ValueError, match="has no rules/noise/window.json at"):
        shared_files.update(misspelled, None, get)


def test_a_folder_moves_whole_or_not_at_all(tmp_path: Path) -> None:
    """Names that clash or need quoting arrive, and a failure or a link out changes nothing."""
    home = "compliance/cases"
    root = tmp_path / "shared"
    held = copied(with_collect()) | {f"{home}/x": b"file", f"{home}/d/y": b"y"}
    hashes = {name: shared_files.digest(body) for name, body in held.items()}

    def start() -> Path:
        shutil.rmtree(root, ignore_errors=True)
        path = shared(root, files=hashes, folders=[home])
        for name in (f"{home}/x", f"{home}/d/y"):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(held[name])
        return path

    get = Repo(with_collect())
    names = ("x/y", "d", "a", "a.new", "a b#c?d")
    get.files |= {f"{home}/{name}": name.encode() for name in names}
    path = start()
    assert shared_files.update(path, None, get)
    found = {p.relative_to(root / home).as_posix() for p in (root / home).rglob("*")}
    assert found == {*names, "x"}, "x is a folder now, and d a file"
    assert list(shared_files.pin_faults(path)) == []
    assert list(shared_files.upstream_faults(path, get)) == []
    (root / home / "note.md").write_bytes(b"")
    (root / "linked").symlink_to(tmp_path)
    (note, link) = shared_files.pin_faults(path)
    assert "note.md isn't in" in note
    assert "linked isn't in" in link

    path = start()
    (root / home / "d/ours").write_bytes(b"in the way of the new d")
    were = {p: p.is_file() and p.read_bytes() for p in root.rglob("*")}
    with pytest.raises(OSError):
        shared_files.update(path, None, get)
    assert were == {p: p.is_file() and p.read_bytes() for p in root.rglob("*")}
    assert [p.name for p in tmp_path.iterdir()] == ["shared"], (
        "nothing is left beside it"
    )

    for other in (tmp_path / "other", root / "other"):
        path = start()
        shutil.rmtree(root / home)
        other.mkdir()
        (root / home).symlink_to(other)
        for run in (
            lambda path=path: list(shared_files.pin_faults(path)),
            lambda path=path: shared_files.update(path, None, get),
        ):
            with pytest.raises(ValueError, match="goes through a link"):
                run()
        assert not list(other.iterdir())

    get.files = {k: v for k, v in get.files.items() if home not in k} | {home: b"x"}
    with pytest.raises(ValueError, match="has no file"):
        shared_files.update(start(), None, get)


def test_an_update_is_judged_by_its_own_checks_and_refused_whole(
    tmp_path: Path,
) -> None:
    """A release may change the schema with the data, and one that fails changes nothing here."""
    both, broken = copy.deepcopy(FILES), copy.deepcopy(FILES)
    for files in (both, broken):
        files[NOISE["macos"]]["more"] = 1
    both["rules/schema.json"]["properties"]["more"] = {"const": 1}
    assert shared_files.update(shared(tmp_path), None, Repo(both))

    path = shared(tmp_path)
    were = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    with pytest.raises(ValueError, match="fail their own checks"):
        shared_files.update(path, None, Repo(broken))
    assert were == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}

    # The last file can't be written, so none is.
    (tmp_path / "b").mkdir()
    with pytest.raises(OSError):
        shared_files.write(tmp_path, {"pin.json": b"x", "new": b"x", "b": b"x"})
    assert path.read_bytes() == were[path]
    assert not [p for p in tmp_path.iterdir() if "new" in p.name]


if __name__ == "__main__":
    sys.exit(pytest.main(["-q", __file__]))
