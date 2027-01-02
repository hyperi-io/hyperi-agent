# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0", "jsonschema==4.26.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_profiles.py
# Purpose:   Tests the checks on the shared profiles, and the query lists made from them
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_profiles.py
"""Tests for scripts/profiles.py, and for how scripts/wef_lists.py places a rule."""

import copy
import subprocess
import sys

import coverage_page
import profiles
import pytest
import wef_lists

import rules

FILES = rules.load(rules.ROOT)
GOAL = {
    "id": "test-goal",
    "what": "Something happens",
    "normal": "Every day",
    "on": {"linux": {"by": ["low"]}},
    "from": "a test",
}
SERVICE = {
    "id": "test-service",
    "name": "Test",
    "overlays": ["web"],
    "on": {"linux": {}},
}


SHOWN = rules.parse((rules.ROOT / coverage_page.DATA).read_text(encoding="utf-8"))[
    "goals"
]


def test_what_the_agent_shows_holds() -> None:
    """Every goal has a source that is read under each profile it names."""
    assert list(coverage_page.faults(FILES, SHOWN)) == []


@pytest.mark.parametrize(
    ("goal", "answers", "said"),
    [
        ("signed-in", None, "signed-in: linux is in one of"),
        ("no-such-goal", {}, "no-such-goal: no goal has this id"),
        # A rule of another OS, and one that isn't there.
        (
            "account-locked-out",
            {"windows": {"macos-screen-locked": []}},
            "nothing the agent reads on windows",
        ),
        (
            "account-locked-out",
            {"windows": {"win-gone": []}},
            "win-gone is nothing the agent reads",
        ),
        # Read from `medium` up, or by a service of another overlay.
        (
            "account-locked-out",
            {"windows": {"win-local-logons": [4624]}},
            "is read under low",
        ),
        (
            "share-opened",
            {"windows": {"win-web-viewstate": [1316]}},
            "win-web-viewstate is read under none of file, high",
        ),
        # A wrong source beside a right one.
        (
            "share-opened",
            {"windows": {"win-shares-opened": [5140], "win-web-viewstate": [1316]}},
            "win-web-viewstate is read under none of",
        ),
        # One of the two profiles has a source.
        (
            "share-opened",
            {"windows": {"win-smb-client-cannot-sign": [3021]}},
            "is read under high",
        ),
        # An event the rule has no query for, and a rule named with none of its events.
        (
            "account-locked-out",
            {"windows": {"win-account-locked-out": [4625]}},
            "win-account-locked-out doesn't collect 4625",
        ),
        (
            "account-locked-out",
            {"windows": {"win-account-locked-out": []}},
            "win-account-locked-out needs the event ids",
        ),
        # No answer at all, an id beside auditd, and one a whole log's rule doesn't name.
        ("account-locked-out", {"windows": {}}, "nothing is named for windows"),
        (
            "kernel-program-loaded",
            {"linux": {"auditd": [1]}},
            "auditd doesn't collect 1",
        ),
        (
            "logs-cleared",
            {"windows": {"win-security-event-log-service": [1108]}},
            "win-security-event-log-service doesn't collect 1108",
        ),
        # No service at a level has log files of its own.
        ("account-locked-out", {"windows": {"services": []}}, "read under low"),
    ],
)
def test_a_claim_that_does_not_hold_is_refused(
    goal: str, answers: dict | None, said: str
) -> None:
    """A goal left out, a source that isn't there and one read under other profiles."""
    shown = {**SHOWN, goal: answers}
    if answers is None:
        del shown[goal]
    found = list(coverage_page.faults(FILES, shown))
    assert any(said in one for one in found), found


@pytest.mark.parametrize(
    ("source", "by", "is_read"),
    [
        # A service has its overlay's rules, and an overlay those of its services.
        ("win-nps", "vpn", True),
        ("win-shares-opened", "file-server", True),
        # An overlay with `low` beside it has nothing of `medium`.
        ("win-local-logons", "developer", False),
        ("win-local-logons", "high", True),
        ("services", "iis", True),
        ("services", "rras", False),
    ],
)
def test_a_source_is_read_where_its_rule_says(
    source: str, by: str, is_read: bool
) -> None:
    """Levels add up, and a service and its overlay stand for each other."""
    assert coverage_page.shows(FILES, "windows", source, by) is is_read


@pytest.mark.parametrize(
    "goals",
    [
        {"signed-in": ["win-local-logons"]},
        {"signed-in": {"windows": ["win-local-logons"]}},
        {"signed-in": {"windows": {"win-local-logons": ["4624"]}}},
        {"signed-in": {"plan9": {}}},
    ],
)
def test_an_answer_in_another_form_is_refused(goals: dict) -> None:
    """A list for an object, an id in quotes and an OS nobody has."""
    data = {"format": 1, "goals": goals}
    assert rules.schema_faults("it", data, coverage_page.SCHEMA)


def test_a_source_from_a_heavier_level_says_so() -> None:
    """A goal of `low` with a second source that starts at `medium`."""
    sources = {"win-failed-logons": [4625], "win-local-logons": [4624]}
    said = coverage_page.read_from(FILES, "windows", ["low"], sources)
    assert said == "Security 4625<br>Security 4624 (from `medium`)"
    sources = {"macos-console-sign-in": [], "macos-privacy-asked": []}
    said = coverage_page.read_from(FILES, "macos", ["low"], sources)
    assert said == "unified log (no integration)<br>unified log (from `high`)"


@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_rule_of_a_provider_alone_names_it(quote: str) -> None:
    """A query with no event ids is shown by its provider, in either quote."""
    xpath = f"*[System[Provider[@Name={quote}AD FS Auditing{quote}]]]"
    rule = {"select": [{"channel": "Security", "xpath": xpath}]}
    found = list(coverage_page.from_queries(rule, [], []))
    assert found == [(("Security, all of AD FS Auditing", ""), set())]


def test_a_pipe_stays_in_its_cell() -> None:
    """A table's row keeps its number of cells."""
    assert coverage_page.row_of("a|b", "c") == "| a&#124;b | c |"


@pytest.mark.parametrize(
    ("xpath", "ids"),
    [
        ("*[System[(EventID=4778 or EventID=4779)]]", [4778, 4779]),
        ("*[System[EventID >= 21 and EventID <= 23]]", [21, 22, 23]),
        ("*[System[(EventID  =  1 or EventID>=3  and  EventID<=4)]]", [1, 3, 4]),
        ("*[System[EventID >= 65535 and EventID <= 9999999999]]", [65535]),
        ("*", []),
    ],
)
def test_the_event_ids_of_a_query_are_read(xpath: str, ids: list[int]) -> None:
    """A list, a range and a whole channel."""
    assert coverage_page.rules.event_ids(xpath) == ids


def test_two_standards_with_one_id_are_refused() -> None:
    """A goal that asks for it would not say which it means."""
    row = profiles.rows(FILES, "standards")[0]
    found = profiles.faults(with_row("standards", row))
    assert f"{row['id']}: two standards have this id" in found


def with_row(kind: str, row: dict, **more: object) -> rules.Files:
    """Return the repo's files with a row added, its fields replaced or taken out."""
    files = copy.deepcopy(FILES)
    kept = {key: value for key, value in (row | more).items() if value is not None}
    profiles.rows(files, kind).append(kept)
    return files


def on(os: str, *by: str, **more: object) -> dict:
    """Return a goal's `on` for one OS."""
    return {"on": {os: {"by": list(by), **more}}}


def test_the_profiles_here_are_whole() -> None:
    """The files here pass, and so do the made-up rows the other tests break."""
    assert profiles.faults(FILES) == []
    assert profiles.faults(with_row("goals", GOAL)) == []
    assert profiles.faults(with_row("services", SERVICE)) == []


@pytest.mark.parametrize(
    ("more", "said"),
    [
        (on("linux", "lowest"), "lowest is no level, overlay or service"),
        (on("macos", "nginx"), "nginx has nothing on macos"),
        (on("macos", "compliance"), "compliance has nothing on macos"),
        (on("linux", "low", "high"), "linux names one"),
        (on("bsd", "low"), "bsd"),
        ({"on": {}}, "on"),
        ({"attack": ["T1002"]}, "T1002 is retired"),
        ({"attack": ["T9999"]}, "T9999 is not in"),
        (on("linux", "low", attack=["T9999"]), "T9999 is not in"),
        ({"asks": ["hipaa 1"]}, "of no standard"),
        (on("linux", "low", asks=["hipaa 1"]), "of no standard"),
        ({"normal_on": [{"overlay": "nginx", "tell": "x"}]}, "nginx is no overlay"),
        ({"normal_on": [{"overlay": "web", "tell": "x"}] * 2}, "web is twice"),
        ({"id": "signed-in"}, "two goals have this id"),
        ({"from": None}, "not valid"),
        ({"what": "x" * 121}, "too long"),
        ({"extra": 1}, "extra"),
    ],
)
def test_a_broken_goal_is_refused(more: dict, said: str) -> None:
    """Each fault is named, by the schema or by what the other files hold."""
    found = profiles.faults(with_row("goals", GOAL, **more))
    assert any(said in one for one in found), found


@pytest.mark.parametrize(
    ("more", "said"),
    [
        ({"overlays": ["developer"]}, "developer is not an overlay of services"),
        ({"overlays": ["webs"]}, "webs is not an overlay of services"),
        ({"id": "web"}, "web: two of the levels"),
        ({"id": "nginx"}, "nginx: two of the levels"),
        ({"id": "low"}, "low: two of the levels"),
        ({"id": "every-service"}, "every-service: two of the levels"),
        ({"on": {"linux": {"not_in_a_package": ["/x"]}}}, "/x is under"),
        ({"on": {"linux": {"readers": {"/x": ["/y"]}}}}, "/x has readers"),
        ({"on": {"linux": {"config": ["etc"]}}}, "does not match"),
        ({"on": {"linux": {"catalogue": ["nginxx"]}}}, "has no nginxx"),
        ({"on": {"linux": {"catalogue": ["nginx"]}}}, "catalogue/ has its id"),
    ],
)
def test_a_broken_service_is_refused(more: dict, said: str) -> None:
    """A service's name is its own, and its overlays are there."""
    found = profiles.faults(with_row("services", SERVICE, **more))
    assert any(said in one for one in found), found


@pytest.mark.parametrize(
    ("row", "said"),
    [
        ({"level": "extreme", "for": "x"}, "in that order"),
        ({"overlay": "unused", "kind": "service", "for": "x"}, "no service is in"),
        ({"overlay": "unused", "kind": "option", "for": "x"}, "not valid"),
        ({"overlay": "web", "kind": "service", "os": ["linux"], "for": "x"}, "labels"),
    ],
)
def test_a_broken_label_is_refused(row: dict, said: str) -> None:
    """The levels are fixed, and an overlay says what it stands for."""
    found = profiles.faults(with_row("labels", row))
    assert any(said in one for one in found), found


@pytest.mark.parametrize(
    ("path", "more", "said"),
    [
        ("collect/windows", {"collect": ["haproxy"]}, "haproxy is no profile"),
        ("collect/windows", {"collect": ["tls-check"]}, "tls-check picks up no event"),
        ("collect/windows", {"collect": ["low", "high"]}, "so it names one"),
        ("collect/windows", {"collect": ["iis"], "without": "sysmon"}, "a level alone"),
        ("collect/macos", {"collect": ["compliance"]}, "compliance is no profile"),
        ("labels/windows", {"goals": ["memory-only-program"]}, "no goal on windows"),
        ("labels/linux", {"goals": ["nothing"]}, "nothing is no goal on linux"),
    ],
)
def test_an_event_rule_names_what_is_there(path: str, more: dict, said: str) -> None:
    """A rule names a profile and a goal with something for its OS."""
    files = copy.deepcopy(FILES)
    files[f"rules/{path}.json"]["rules"][0].update(more)
    found = profiles.faults(files)
    assert any(said in one for one in found), found


def test_a_logged_command_shows_each_goal_of_its_key() -> None:
    """`developer`, `high` and `jump` each log every command a person runs."""
    keys = FILES["rules/labels/linux.json"]["rules"]
    held = next(row["goals"] for row in keys if row.get("key") == "session_exec")
    short = []
    for row in profiles.rows(FILES, "goals"):
        by = set(row["on"].get("linux", {}).get("by", ()))
        at_high = by & set(rules.LEVELS)
        if row["id"] in held and not (at_high and {"developer", "jump"} <= by):
            short.append(row["id"])
    assert short == []


@pytest.mark.parametrize(
    ("os", "id", "kinds"),
    [
        ("linux", "etcd", {"logs"}),
        ("linux", "etcd-pods", {"container logs"}),
        ("linux", "kube-control-plane", {"logs", "container logs"}),
        ("windows", "docker", {"logs", "container logs"}),
    ],
)
def test_a_definition_says_what_it_reads(os: str, id: str, kinds: set[str]) -> None:
    """Container logs wait for a setting, so the page has them apart."""
    assert profiles.reads(os, id) == kinds


# A line of each service's config that starts programs, and one that doesn't.
STARTS = {
    "dnsmasq": ("dhcp-scriptuser = dnsmasq", "#dhcp-scriptuser=dnsmasq"),
    "freeradius": ("\tntlm_auth = /usr/bin/ntlm_auth", "#\tntlm_auth = /bin/x"),
    "isc-dhcpd": ('execute ("/bin/x");', '# execute("/bin/x");'),
    "kea": (
        '"library": "/usr/lib/libdhcp_run_script.so"',
        '// "libdhcp_run_script.so"',
    ),
    "openvpn": ("route-pre-down /etc/openvpn/down.sh", "update-resolv up"),
    "postgresql": ("archive_command = 'cp %p /x'", "archive_command = ''"),
}


def test_each_pattern_for_a_service_that_starts_programs_matches_its_config() -> None:
    """The integrations give these to `grep -E`."""
    found = {}
    for row in profiles.rows(FILES, "services"):
        on_linux = row["on"].get("linux", {})
        if starts := on_linux.get("starts_programs_if"):
            lines = "\n".join(STARTS[row["id"]])
            command = ["grep", "-E", "--", starts["line"]]
            ran = subprocess.run(  # noqa: S603
                command, input=lines, capture_output=True, encoding="utf-8", check=True
            )
            found[row["id"]] = ran.stdout
    assert found == {id: f"{line}\n" for id, (line, _) in STARTS.items()}


@pytest.mark.parametrize("kind", ["goals", "schema"])
def test_a_missing_file_is_told(kind: str) -> None:
    """One line says so, with no schema errors after it."""
    gone = f"rules/profiles/{kind}.json"
    files = {name: file for name, file in FILES.items() if name != gone}
    assert profiles.faults(files) == [f"{gone}: it isn't there"]


def test_a_file_nothing_reads_is_told() -> None:
    """A misspelt file name would otherwise pass."""
    faults = profiles.faults({**FILES, "rules/profiles/lables.json": {}})
    assert faults == ["rules/profiles/lables.json: nothing reads this file"]


def test_a_rule_is_in_the_list_of_each_service_that_has_it() -> None:
    """A level holds those below it, with no query twice, and an overlay its services'."""

    def rule(name: str, *collect: str, **more: object) -> dict:
        return {"id": name, "collect": list(collect), "select": name, **more}

    made = [
        rule("a", "low"),
        rule("b", "medium", "file"),
        rule("c", "low", without="sysmon", select="b"),
        rule("d", "medium", without="sysmon"),
        rule("e", "smb"),
    ]
    services = [
        {"id": "smb", "overlays": ["file"], "on": {"windows": {}}},
        {"id": "nfs", "overlays": ["file"], "on": {"linux": {}}},
        {"id": "idle", "overlays": ["web"], "on": {"windows": {}}},
    ]
    found = {
        name: "".join(row["id"] for row in held)
        for name, held in wef_lists.picked(made, services).items()
    }
    assert found == {
        "low": "a",
        "medium": "ab",
        "high": "ab",
        "no-sysmon-low": "c",
        "no-sysmon-medium": "d",
        "no-sysmon-high": "d",
        "smb": "be",
    }


if __name__ == "__main__":
    sys.exit(pytest.main(["-q", __file__]))
