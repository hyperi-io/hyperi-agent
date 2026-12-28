# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_attack.py
# Purpose:   Tests scripts/attack.py on small STIX bundles
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_attack.py
"""Tests for scripts/attack.py."""

import copy
import json
import sys
from pathlib import Path

import pytest

import attack


def reference(external_id: str) -> list[dict]:
    """Return a STIX reference list naming an ATT&CK id."""
    return [
        {"source_name": "other", "external_id": "X1"},
        {"source_name": "mitre-attack", "external_id": external_id},
    ]


def technique(external_id: str, name: str, *phases: str, **more: bool | str) -> dict:
    """Return a STIX technique, its STIX id made from its ATT&CK id."""
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{external_id}",
        "name": name,
        "external_references": reference(external_id),
        "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": phase} for phase in phases
        ],
        **more,
    }


def moved(old: str, new: str) -> dict:
    """Return the STIX relationship that says old was replaced by new."""
    return {
        "type": "relationship",
        "relationship_type": "revoked-by",
        "source_ref": f"attack-pattern--{old}",
        "target_ref": f"attack-pattern--{new}",
    }


BUNDLE = {
    "objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "20.2"},
        *(
            {
                "type": "x-mitre-tactic",
                "id": f"x-mitre-tactic--{tactic}",
                "name": name,
                "x_mitre_shortname": short,
                "external_references": reference(tactic),
            }
            for tactic, name, short in (
                ("TA0003", "Persistence", "persistence"),
                ("TA0002", "Execution", "execution"),
            )
        ),
        technique("T1053", "Scheduled Task/Job", "persistence", "execution"),
        technique("T1053.003", "Cron", "persistence"),
        technique("T1168", "Local Job Scheduling", revoked=True),
        technique("T1100", "Middle", revoked=True),
        technique("T1099", "Oldest", revoked=True),
        technique("T1064", "Scripting", x_mitre_deprecated=True),
        technique("T1065", "To a Dead End", revoked=True),
        moved("T1168", "T1053.003"),
        moved("T1099", "T1100"),
        moved("T1100", "T1053"),
        moved("T1065", "T1064"),
    ]
}


def with_objects(*extra: dict) -> dict:
    """Return the test bundle with more objects."""
    return {"objects": [*copy.deepcopy(BUNDLE["objects"]), *extra]}


def test_a_bundle_is_cut_down_to_ids_names_tactics_and_replacements() -> None:
    """An id moved twice gets the last one, and a dead end gets none."""
    assert attack.reduce_bundle(BUNDLE) == {
        "attack_version": "20.2",
        "tactics": {"TA0003": "Persistence", "TA0002": "Execution"},
        "techniques": {
            "T1053": {"name": "Scheduled Task/Job", "tactics": ["TA0002", "TA0003"]},
            "T1053.003": {"name": "Cron", "tactics": ["TA0003"]},
        },
        "retired": {
            "T1168": {"name": "Local Job Scheduling", "now": "T1053.003"},
            "T1100": {"name": "Middle", "now": "T1053"},
            "T1099": {"name": "Oldest", "now": "T1053"},
            "T1064": {"name": "Scripting", "now": None},
            "T1065": {"name": "To a Dead End", "now": None},
        },
    }


@pytest.mark.parametrize(
    ("bundle", "message"),
    [
        ({"objects": []}, "0 collections"),
        ({"objects": BUNDLE["objects"][:3]}, "no live technique"),
        (with_objects(BUNDLE["objects"][0]), "2 collections"),
        (
            with_objects(technique("T1053", "Again", "execution", id="other")),
            "appears twice",
        ),
        (with_objects(technique("T9", "Short", "execution")), "no id like"),
        (with_objects(technique("T1059.001", "Lost", "execution")), "no live parent"),
        (with_objects(BUNDLE["objects"][3]), "appears twice"),
        (with_objects(BUNDLE["objects"][1]), "appears twice"),
        (with_objects(moved("T1168", "T1053")), "appears twice"),
        (with_objects(moved("T1064", "T1999")), "which is missing"),
        (with_objects(technique("T1200", "No Tactic")), "has no tactic"),
        (
            with_objects(technique("T\uff11200", "Wide Digit", "execution")),
            "no id like",
        ),
        (
            with_objects(
                technique("T1201", "A", revoked=True),
                technique("T1202", "B", revoked=True),
                moved("T1201", "T1202"),
                moved("T1202", "T1201"),
            ),
            "in a circle",
        ),
        *(
            (with_objects(technique("T1200", name, "execution")), "unexpected")
            for name in (
                "a,technique_name=b",
                "a\n::set-output",
                "<img>",
                "[a](https://example.com)",
                "@team",
                "`a`",
                "Fixes #12",
                "https://example.com",
                "",
                " ",
                "x" * 121,
            )
        ),
    ],
)
def test_a_bundle_that_is_wrong_is_refused(bundle: dict, message: str) -> None:
    """A bundle that is damaged or hostile raises, so no file is written."""
    with pytest.raises(ValueError, match=message):
        attack.reduce_bundle(bundle)


def test_names_mitre_uses_are_taken() -> None:
    """An accent, a slash, brackets and an underscore are all in the current release."""
    for name in (
        "Process Doppelgänging",
        "Scheduled Task/Job",
        "COR_PROFILER",
        "A (B)",
    ):
        assert attack.checked_name(name) == name


def test_the_file_has_one_line_an_id_in_order() -> None:
    """The text reads back as the same data, whatever order the bundle was in."""
    data = attack.reduce_bundle(BUNDLE)
    turned = attack.reduce_bundle({"objects": BUNDLE["objects"][::-1]})
    text = attack.render(data)
    assert text == attack.render(turned)
    assert json.loads(text) == data
    assert text.count("\n    ") == 2 + 2 + 5


def test_a_report_names_every_kind_of_change() -> None:
    """Each section shows with its count, and no change gives the first line alone."""
    old = attack.reduce_bundle(BUNDLE)
    old["attack_version"] = "19.2"
    old["techniques"] = {
        "T1053": {"name": "Scheduled Task", "tactics": ["TA0002"]},
        "T1064": {"name": "Scripting", "tactics": ["TA0002"]},
        "T1168": {"name": "Local Job Scheduling", "tactics": ["TA0002"]},
        "T1300": {"name": "Vanished", "tactics": ["TA0002"]},
    }
    old["tactics"]["TA0003"] = "Staying"
    old["retired"]["T1301"] = {"name": "Forgotten", "now": "T1053"}
    new = attack.reduce_bundle(BUNDLE)
    text = attack.report(old, new)
    for line in (
        "ATT&CK 19.2 to 20.2.",
        "Retired (2):",
        "- T1064 Scripting: now nothing, so check by hand",
        "- T1168 Local Job Scheduling: now T1053.003",
        "Missing from the release, so check by hand (2):",
        "- T1300 Vanished",
        "- T1301 Forgotten",
        "New, so decide which rules cover them (1):",
        "- T1053.003 Cron",
        "Renamed (1):",
        "- T1053 Scheduled Task: now Scheduled Task/Job",
        "Tactics changed (1):",
        "- T1053 Scheduled Task/Job: TA0002 to TA0002 TA0003",
        "Tactic names changed (1):",
        "- TA0003: Staying to Persistence",
    ):
        assert line in text.splitlines()
    assert attack.report(new, new) == "ATT&CK 20.2 to 20.2.\n"


def test_a_report_names_a_replacement_that_moved_or_went() -> None:
    """A rule on the old id starts to fail once its replacement is gone."""
    old = attack.reduce_bundle(BUNDLE)
    old["retired"]["T1064"]["now"] = "T1053"
    old["retired"]["T1168"]["now"] = "T1053"
    lines = attack.report(old, attack.reduce_bundle(BUNDLE)).splitlines()
    assert "Replacement changed (2):" in lines
    assert "- T1064 Scripting: T1053 to nothing, so check by hand" in lines
    assert "- T1168 Local Job Scheduling: T1053 to T1053.003" in lines


def test_a_live_technique_ends_the_search_for_a_replacement() -> None:
    """MITRE can bring an id back and leave its old move in the bundle."""
    data = attack.reduce_bundle(with_objects(moved("T1053", "T1064")))
    assert data["retired"]["T1100"]["now"] == "T1053"


LICENCE = b"""License\r
MITRE hereby grants you a non-exclusive, royalty-free license to use\r
ATT&CK(R) for research.\r
"(c) 2026 The MITRE Corporation. This work is reproduced and distributed\r
with the permission of The MITRE Corporation."\r
"""


def test_the_files_are_made_and_compared_byte_for_byte(tmp_path: Path) -> None:
    """Only a file that differs is stale, and a changed line ending differs."""
    wanted = attack.make("v20.2", json.dumps(BUNDLE).encode(), LICENCE)
    assert list(wanted) == ["attack.json", "LICENSE-MITRE.txt"]
    assert "\r" not in wanted["LICENSE-MITRE.txt"]
    assert attack.stale_files(tmp_path, wanted) == list(wanted)
    for name, text in wanted.items():
        (tmp_path / name).write_text(text, encoding="utf-8", newline="\n")
    assert attack.stale_files(tmp_path, wanted) == []
    text = wanted["attack.json"]
    (tmp_path / "attack.json").write_text(text, encoding="utf-8", newline="\r\n")
    assert attack.stale_files(tmp_path, wanted) == ["attack.json"]


@pytest.mark.parametrize(
    ("ref", "licence", "message"),
    [
        ("v20.1", LICENCE, "holds version 20.2"),
        ("v20.2", b"", "not MITRE's"),
        ("v20.2", b"<html>404</html>", "not MITRE's"),
        ("v20.2", LICENCE.split(b'"')[0], "not MITRE's"),
    ],
)
def test_a_wrong_version_or_licence_is_refused(
    ref: str, licence: bytes, message: str
) -> None:
    """MITRE's terms ask for the licence and the copyright line in every copy."""
    with pytest.raises(ValueError, match=message):
        attack.make(ref, json.dumps(BUNDLE).encode(), licence)


@pytest.mark.parametrize("ref", ["master", "v20", "v20.2/../../other", "", "20.2"])
def test_a_ref_that_is_not_a_release_tag_is_refused(ref: str) -> None:
    """The ref goes into a URL."""
    with pytest.raises(ValueError, match="not an ATT&CK release tag"):
        attack.checked_ref(ref)


def test_a_pinned_commit_is_the_one_mitres_tag_points_at() -> None:
    """GitHub serves a fork's commit under MITRE's address, so the tag has the say."""
    pin = {"version": "v20.2", "commit": "a" * 40}
    assert attack.pinned_commit(pin, "a" * 40) == "a" * 40
    with pytest.raises(ValueError, match="MITRE's v20.2 is b"):
        attack.pinned_commit(pin, "b" * 40)


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "http://api.github.com/", "https://example.com/"]
)
def test_only_github_is_read(url: str) -> None:
    """Any other URL raises before a request."""
    with pytest.raises(ValueError, match="not a GitHub URL"):
        attack.fetch(url)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "-p", "no:cacheprovider"]))
