# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0", "pyyaml>=6.0.5,<7"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_ansible.py
# Purpose:   Tests the Ansible role's settings, joined profiles and copied files
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_ansible.py [--write]
#   --write makes the copied files again from their sources, and tests nothing.
"""Tests for the Ansible role in ansible/, on the oldest and newest ansible-core it supports."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SHARED = ROOT / "ansible/shared"
ROLE = ROOT / "ansible/roles/hyperi_agent"
INSTALLER = ROOT / "installer/linux/install.sh"
REMOVER = ROOT / "installer/Remove-AgentData.ps1"
# Each ansible-core release, and a Python its control node runs on.
CORES = {"2.16.20": "3.12", "2.22.1": "3.14"}
OSES = ("linux", "macos", "windows")
LISTS = ("profiles", "leave_out", "taken_off", "skipped", "replaced", "config")
PROFILES = ROOT / "rules/profiles"
PLAY = [
    {
        "hosts": "all",
        "gather_facts": False,
        "tasks": [
            {
                "ansible.builtin.include_role": {
                    "name": "hyperi_agent",
                    "tasks_from": "check",
                    "public": True,
                }
            },
            {
                "ansible.builtin.debug": {
                    "msg": "JOINED {{ hyperi_joined | combine({'config': hyperi_agent_wanted, 'text': hyperi_agent_text}) | to_json | b64encode }} END"
                }
            },
        ],
    }
]

WHOLE_ROLE = [{"hosts": "all", "gather_facts": False, "roles": ["hyperi_agent"]}]
# Stands in for win_powershell: notes the parameters, and answers as the case says.
ANSWERS = """
import json
from pathlib import Path
from ansible.plugins.action import ActionBase

class ActionModule(ActionBase):
    _supports_check_mode = True

    def run(self, tmp=None, task_vars=None):
        given = self._task.args["parameters"]
        self._find_needle("files", self._task.args["path"])
        # The module skips a script that has no WhatIf.
        if self._task.check_mode:
            return {"changed": True, "msg": "skipped, running in check mode"}
        with Path("steps").open("a") as steps:
            steps.write(json.dumps({**given, "Host": task_vars["inventory_hostname"]}) + "\\n")
        answer = self._templar.template(task_vars["answers"]).get(given["Action"], {})
        # As a module does, so the most detailed output would show what isn't kept from it.
        said = {"invocation": {"module_args": self._task.args}}
        if "throws" in answer:
            error = [{"exception": {"message": answer["throws"]}}]
            return {**said, "failed": True, "changed": True, "error": error, "result": answer}
        return {**said, "changed": given["Action"] == "configure", "error": [], "result": answer}
"""

# Stands in for systemctl. The folder it is in holds the service's state, and a config that says bad doesn't start.
SYSTEMCTL = """#!/bin/sh
cd "${0%/*}/.."
verb=$1
[ -e hyperi-agent ] || exit 5
case "${verb}" in
is-active) [ "$2" = --quiet ] || cat active; grep -qx active active ;;
is-enabled) if [ -e masked ]; then echo masked; else cat enabled; fi ;;
restart)
	[ ! -e masked ] || exit 1
	if [ -e cut ]; then rm cut; kill -9 "${PPID}"; exit; fi
	if grep -q bad etc/agent.yaml; then echo failed >active; else echo active >active; cp etc/agent.yaml state/last-good-config.yaml; fi ;;
stop) echo inactive >active ;;
reset-failed) sed -i s/failed/inactive/ active ;;
enable) echo enabled >enabled ;;
disable) echo disabled >enabled ;;
mask) : >masked ;;
unmask) rm -f masked ;;
esac
"""
OTHERS = {
    "journalctl": "echo agent starting; echo the first records since the start are delivered",
    "chown": ":",
    "sleep": ":",
    "dpkg-query": "exit 1",
    "apk": "exit 1",
    "rpm": "exit 1",
}
FOLDERS = {
    "/etc/hyperi-agent": "etc",
    "/var/lib/hyperi-agent": "state",
    "/usr/bin/hyperi-agent": "hyperi-agent",
    "/run/systemd/system": ".",
    "-user 0 ": "",
}
OLD, GOOD, BAD = '{"is": "old"}\n', '{"is": "good"}\n', '{"is": "bad"}\n'


def load(path: Path) -> Any:
    """Return what a JSON or YAML file holds."""
    return yaml.safe_load(path.read_text())


def names() -> bytes:
    """Return names.json: every profile and service, with the OSes that have something for it."""
    services = load(PROFILES / "services.json")["services"]
    found = {service["id"]: set(service["on"]) for service in services}
    for label in load(PROFILES / "labels.json")["labels"]:
        if "level" in label:
            found[label["level"]] = set(OSES)
        elif "os" in label:
            found[label["overlay"]] = set(label["os"])
        else:
            of_it = [
                set(s["on"]) for s in services if label["overlay"] in s["overlays"]
            ]
            found[label["overlay"]] = set().union(*of_it)
    lines = [
        f"{json.dumps(name)}: {json.dumps(sorted(found[name]))}"
        for name in sorted(found)
    ]
    return ("{\n" + ",\n".join(lines) + "\n}\n").encode()


def key(variable: str) -> bytes:
    """Return the public key that install.sh holds in a variable."""
    return (
        re.search(rf'^{variable}="([^"]+)"', INSTALLER.read_text(), re.MULTILINE)[1]
        + "\n"
    ).encode()


def copies() -> dict[Path, bytes]:
    """Return each copied file with what it has to hold."""
    return {
        SHARED / "names.json": names(),
        ROLE / "files/names.json": names(),
        ROLE / "tasks/profiles.yml": (SHARED / "profiles.yml").read_bytes(),
        # Left unstamped, it would add its repo as a release and warn about a beta's.
        ROLE / "files/install.sh": INSTALLER.read_bytes().replace(
            b"@CHANNEL@", b"release"
        ),
        ROLE / "files/Remove-AgentData.ps1": REMOVER.read_bytes(),
        ROLE / "files/hyperi-packages.asc": key("packaging_key"),
        ROLE / "files/hyperi-agent.rsa.pub": key("apk_key"),
    }


CASES = load(SHARED / "cases.json")["cases"]
# The agent's own cases, which the other roles don't share.
OWN = [
    {
        "name": "no receiver",
        "os": "linux",
        "vars": {"hyperi_receiver_address": ""},
        "error": "Set hyperi_receiver_address",
    },
    {
        "name": "in no OS group",
        "os": "servers",
        "error": "has to be in one of the groups",
    },
    {
        "name": "in an old Linux group and the Windows one",
        "os": "windows",
        "groups": {"linux_legacy": {}},
        "error": "has to be in one of the groups",
    },
    {
        "name": "SSH and no shell",
        "os": "windows",
        "vars": {"ansible_connection": "ssh"},
        "error": "needs ansible_shell_type",
    },
    {
        "name": "profiles in the agent's config",
        "os": "linux",
        "vars": {"hyperi_agent_config": {"profiles": ["low"]}},
        "error": "hyperi_agent_config takes no profiles",
    },
    {
        "name": "a vaulted value in the agent's config",
        "os": "linux",
        "vaulted": "made-up-value",
        "config": {"sink": {"headers": {"authorization": "made-up-value"}}},
        "text": '"authorization": "made-up-value"',
    },
    {
        "name": "text that YAML would read as a number",
        "os": "linux",
        "vars": {"hyperi_agent_config": {"agent": {"fields": {"site": "0892"}}}},
        "text": '"site": "0892"',
    },
    {
        "name": "an integration that sends",
        "os": "linux",
        "play_role": "hyperi_linux",
        "error": "hyperi_linux is in this play",
    },
    {
        "name": "an integration that leaves the sending to the agent",
        "os": "linux",
        "play_role": "hyperi_linux",
        "vars": {"hyperi_forward": False},
        "profiles": [],
    },
    {
        "name": "the shared settings in the agent's config",
        "os": "linux",
        "groups": {"all": {"hyperi_profiles_all": ["low", "web"]}},
        "vars": {
            "hyperi_attack_labels": True,
            "hyperi_containers": True,
            "hyperi_tls_check_profile": "mozilla-modern",
            "hyperi_agent_config": {"discover": {"services": "all"}},
        },
        "config": {
            "sink": {
                "type": "http",
                "endpoints": [{"url": "https://receiver.example.com"}],
            },
            "attack_labels": True,
            "checks": {"tls": {"profile": "mozilla-modern"}},
            "discover": {"containers": True, "services": "all"},
            "profiles": ["low", "web"],
        },
    },
    {
        "name": "a service the site defines itself",
        "os": "linux",
        "groups": {"all": {"hyperi_profiles_all": ["shop", "iis"]}},
        "vars": {
            "hyperi_agent_own_services": {"shop": ["linux"], "iis": ["linux"]},
            "hyperi_leave_out": ["iis"],
        },
        "profiles": ["shop"],
        "leave_out": ["iis"],
    },
]

# What windows.ps1 reads on a host whose agent runs, on one it was stopped on, and on one without it.
RUNS = {
    "version": "0.6.6",
    "present": True,
    "cut": False,
    "cut_stopped": False,
    "cut_due": False,
    "loads": "0" * 40,
    "service": "Running",
    "start_mode": "Auto",
    "exit_code": 0,
    "has_config": True,
    "config": "0" * 40,
    "beside": False,
}
STOPPED = {**RUNS, "service": "Stopped"}
CUT = {**STOPPED, "cut": True}
BARE = {
    **RUNS,
    "version": "",
    "present": False,
    "service": "",
    "start_mode": "",
    "has_config": False,
}
BESIDE = {**RUNS, "beside": True}
WENT = {
    "took": ["HyperI Agent"],
    "restart": False,
    "left": [],
    "files": 2,
    "bytes": 9,
    "folders": ["D:\\state"],
}
WROTE = {"install": {"restart": True}, "configure": {"note": None}}
INSTALLED = ["read", "install", "configure", "finish"]
CONFIGURED = ["read", "configure", "finish"]
ARRIVAL = {"hyperi_agent_arrival_check": "{{ playbook_dir }}/arrival.yml"}


def sink(*urls: str, **more: Any) -> dict[str, Any]:
    """Return the setting that sends to these receivers."""
    endpoints = [{"url": url} for url in urls]
    return {"hyperi_agent_config": {"sink": {"endpoints": endpoints, **more}}}


def sink_and(**more: Any) -> dict[str, Any]:
    """Return the setting that adds these sections to the agent's config."""
    return {"hyperi_agent_config": more}


# The answers, the steps they lead to, and the parameters of the last one that isn't finish.
WINDOWS = [
    {
        "name": "windows: no agent",
        "answers": {"read": BARE, **WROTE},
        "steps": INSTALLED,
        "given": {"Fresh": "True", "Held": "False"},
        "says": "This role doesn't restart it",
    },
    {
        "name": "windows: an agent, and no version asked for",
        "answers": {"read": RUNS, **WROTE},
        "steps": CONFIGURED,
        "given": {
            "Fresh": "False",
            "Held": "False",
            "StartMode": "Auto",
            "Receivers": "receiver.example.com,443",
        },
    },
    {
        "name": "windows: no agent, and a play that only checks",
        "play": {"check_mode": True},
        "answers": {"read": BARE, **WROTE},
        "steps": ["read"],
    },
    {
        "name": "windows: an agent too old for the role",
        "answers": {"read": {**RUNS, "version": "0.6.5"}},
        "steps": ["read"],
        "error": "this role needs 0.6.6 or later",
    },
    {
        "name": "windows: an agent whose service is gone",
        "answers": {"read": {**RUNS, "service": "", "start_mode": ""}, **WROTE},
        "steps": INSTALLED,
        "given": {"Fresh": "True", "Held": "False"},
    },
    {
        "name": "windows: what the check of a delivery goes by",
        "answers": {"read": RUNS, **WROTE},
        "vars": sink_and(
            agent={"fields": {"level": "error"}},
            log={"level": "WARN"},
            pipeline={"sink_failing_secs": 60, "max_wait_ms": 90000},
        ),
        "steps": CONFIGURED,
        "given": {"LogLevel": "warn", "FailingSecs": "60", "MaxWaitSecs": "90"},
    },
    {
        "name": "windows: another version",
        "answers": {"read": RUNS, **WROTE},
        "vars": {"hyperi_agent_version": "0.6.7"},
        "steps": INSTALLED,
        "given": {"Version": "0.6.7", "Fresh": "True"},
    },
    {
        "name": "windows: another version that doesn't install",
        "answers": {"read": RUNS, "install": {"throws": "msiexec exited 1603"}},
        "vars": {"hyperi_agent_version": "0.6.7"},
        "steps": ["read", "install", "putback"],
        "error": "msiexec exited 1603",
    },
    {
        "name": "windows: an agent that can't run",
        "answers": {"read": {**STOPPED, "version": ""}, **WROTE},
        "steps": INSTALLED,
        "given": {"Fresh": "True", "Held": "True"},
    },
    {
        "name": "windows: three receivers",
        "answers": {"read": RUNS, **WROTE},
        "vars": sink(
            "http://a.example.com",
            "https://b.example.com:8443/in",
            "https://[2001:db8::1]",
        ),
        "steps": CONFIGURED,
        "given": {"Receivers": "a.example.com,80 b.example.com,8443 2001:db8::1,443"},
    },
    {
        "name": "windows: a log that says nothing of the deliveries",
        "answers": {"read": RUNS, "configure": {"note": "The log is quiet."}},
        "steps": CONFIGURED,
        "says": "The log is quiet. Set hyperi_agent_arrival_check",
    },
    {
        "name": "windows: a run cut short left the service stopped",
        "answers": {"read": CUT, **WROTE},
        "steps": CONFIGURED,
        "given": {"Held": "False"},
    },
    {
        "name": "windows: a run cut short on a service the site stopped",
        "answers": {
            "read": {**CUT, "cut_stopped": True},
            **WROTE,
        },
        "steps": CONFIGURED,
        "given": {"Held": "True", "Stopped": "True"},
    },
    {
        "name": "windows: a start cut short on a service the site had stopped",
        "answers": {"read": {**RUNS, "cut": True, "cut_stopped": True}, **WROTE},
        "vars": {"hyperi_agent_service_state": "started"},
        "steps": CONFIGURED,
        "given": {"Held": "False", "Stopped": "True"},
    },
    {
        "name": "windows: an install cut short",
        "answers": {"read": {**CUT, "cut_due": True}, **WROTE},
        "steps": INSTALLED,
        "given": {"Fresh": "True"},
    },
    {
        "name": "windows: a check after a run cut short",
        "answers": {"read": CUT},
        "check": True,
        "steps": ["read"],
        "says": "A run before this one was cut short.",
    },
    {
        "name": "windows: a receiver behind a proxy",
        "answers": {"read": RUNS, **WROTE},
        "vars": sink("https://a.example.com", proxy="http://proxy.example.com:3128"),
        "steps": CONFIGURED,
        "given": {"Receivers": ""},
    },
    {
        "name": "windows: a service the site stopped",
        "answers": {"read": STOPPED, **WROTE},
        "steps": CONFIGURED,
        "given": {"Held": "True"},
    },
    {
        "name": "windows: a service the site disabled",
        "answers": {"read": {**RUNS, "start_mode": "Disabled"}, **WROTE},
        "steps": CONFIGURED,
        "given": {"Held": "True", "Stopped": "False", "Ran": "True"},
    },
    {
        "name": "windows: a service not started since Windows did",
        "answers": {"read": {**STOPPED, "exit_code": 1077}, **WROTE},
        "steps": CONFIGURED,
        "given": {"Held": "False"},
    },
    {
        "name": "windows: a stopped service that has to run",
        "answers": {"read": STOPPED, **WROTE},
        "vars": {"hyperi_agent_service_state": "started"},
        "steps": CONFIGURED,
        "given": {"Held": "False", "ServiceState": "started", "Stopped": "True"},
    },
    {
        "name": "windows: a read that fails",
        "answers": {"read": {"throws": "has to be an administrator"}},
        "steps": ["read"],
        "error": "has to be an administrator",
    },
    {
        "name": "windows: a config the agent rejects",
        "answers": {
            "read": RUNS,
            "configure": {"throws": "rejects the new config", "restored": True},
        },
        "steps": ["read", "configure"],
        "error": "rejects the new config",
    },
    {
        "name": "windows: events that don't arrive",
        "answers": {"read": RUNS, **WROTE, "putback": {"said": "It is back."}},
        "vars": ARRIVAL,
        "steps": ["read", "configure", "putback"],
        "error": "no event arrived It is back.",
    },
    {
        "name": "windows: a hidden reason why events don't arrive",
        "answers": {"read": RUNS, **WROTE, "putback": {"said": "It is back."}},
        "vars": ARRIVAL,
        "arrival": {"no_log": True},
        "steps": ["read", "configure", "putback"],
        "error": "A task failed and its no_log hides why: Look. It is back.",
        "hides": "no event arrived",
    },
    {
        "name": "windows: an integration on the host",
        "answers": {"read": BESIDE},
        "steps": ["read"],
        "error": "an endpoint integration is on this host",
    },
    {
        "name": "windows: an integration that leaves the sending to the agent",
        "answers": {"read": BESIDE, **WROTE},
        "vars": {"hyperi_forward": False},
        "steps": CONFIGURED,
    },
    {
        "name": "windows: a removal beside an integration",
        "answers": {"read": BESIDE, "remove": WENT},
        "vars": {"hyperi_agent_state": "absent"},
        "steps": ["read", "remove"],
        "given": {"Check": "False", "Purge": "False"},
        "says": "2 files may hold records the agent hadn't sent, 9 bytes in D:",
    },
    {
        "name": "windows: a check of a removal",
        "answers": {"read": RUNS, "remove": {**WENT, "files": 0}},
        "vars": {"hyperi_agent_state": "absent", "hyperi_agent_purge": True},
        "check": True,
        "steps": ["read", "remove"],
        "given": {"Check": "True", "Purge": "True"},
        "says": "Would be removed: HyperI Agent",
    },
    {
        "name": "windows: a check of a host without the agent",
        "answers": {"read": BARE},
        "check": True,
        "steps": ["read"],
        "says": "hyperi-agent (none) would become the newest",
    },
    {
        "name": "windows: a check of another config",
        "answers": {"read": RUNS},
        "check": True,
        "steps": ["read"],
        "says": "agent.yaml would be written",
    },
    {
        "name": "windows: a check of a stopped service that has to run",
        "answers": {"read": STOPPED},
        "vars": {"hyperi_agent_service_state": "started"},
        "check": True,
        "steps": ["read"],
        "says": "The service is Stopped and would be started",
    },
    {
        "name": "windows: a check of a service that has to start with Windows",
        "answers": {"read": {**RUNS, "start_mode": "Manual"}},
        "vars": {"hyperi_agent_service_state": "started"},
        "check": True,
        "steps": ["read"],
        "says": "start type is Manual and would be Auto",
    },
]
SECRET = "made-up-token"


def playbook(core: str) -> list[str]:
    """Return the command that runs `ansible-playbook` from one ansible-core release."""
    tool = ["uv", "tool", "run", "--python", CORES[core], "--from"]
    return [*tool, f"ansible-core=={core}", "ansible-playbook"]


def vaulted(core: str, folder: str, value: str) -> str:
    """Return what a site's vars file holds for a value encrypted with ansible-vault."""
    Path(folder, "password").write_text("made-up", encoding="utf-8")
    vault = [*playbook(core)[:-1], "ansible-vault", "encrypt_string"]
    done = subprocess.run(
        [*vault, "--vault-password-file", "password", value],
        cwd=folder, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=300, check=True,
    )  # fmt: skip
    return done.stdout


def environment(folder: str) -> dict[str, str]:
    """Return the environment in which Ansible finds the role, and its collections in a folder."""
    return {
        **os.environ,
        "ANSIBLE_ROLES_PATH": str(ROLE.parent),
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_HOME": folder,
        "ANSIBLE_COLLECTIONS_PATH": folder,
        # A case has a group name that this setting could change.
        "ANSIBLE_TRANSFORM_INVALID_GROUP_CHARS": "never",
    }


def add_answers(folder: str) -> None:
    """Put the stand-in for win_powershell in a folder of collections."""
    actions = Path(folder, "ansible_collections/ansible/windows/plugins/action")
    actions.mkdir(parents=True)
    Path(actions, "win_powershell.py").write_text(ANSWERS, encoding="utf-8")


def run(case: dict[str, Any], core: str, *more: str) -> tuple[int, str]:
    """Run the role on one host, and return the exit code and the output.

    A case with answers runs the whole role, and its output ends with the steps it took.
    Any other runs the role's check of the settings, in check mode.
    """
    whole = "answers" in case
    groups = dict(case.get("groups", {}))
    top = {
        "hosts": {"host1": case.get("host", {})},
        "vars": {
            "ansible_connection": "local",
            "hyperi_receiver_address": "receiver.example.com",
            **groups.pop("all", {}),
            **case.get("vars", {}),
        },
    }
    if "own" in case:
        top["vars"]["hyperi_agent_profiles"] = case["own"]
    if whole:
        top["vars"]["answers"] = case["answers"]
    groups[case.get("os", "windows")] = {}
    top["children"] = {
        n: {"hosts": {"host1": None}, "vars": v} for n, v in groups.items()
    }
    with tempfile.TemporaryDirectory() as folder:
        play = PLAY
        if "play_role" in case:
            Path(folder, "roles", case["play_role"], "tasks").mkdir(parents=True)
            Path(folder, "roles", case["play_role"], "tasks/main.yml").write_text(
                "[]\n"
            )
            play = [{**PLAY[0], "roles": [case["play_role"]]}]
        if whole:
            play = [{**WHOLE_ROLE[0], **case.get("play", {})}]
            add_answers(folder)
            fail = {"ansible.builtin.fail": {"msg": "no event arrived"}}
            arrival = {"name": "Look", **fail, **case.get("arrival", {})}
            Path(folder, "arrival.yml").write_text(json.dumps([arrival]))
        Path(folder, "play.yml").write_text(json.dumps(play))
        Path(folder, "hosts.yml").write_text(json.dumps({"all": top}))
        check = ["--check"] if case.get("check", not whole) else []
        if "vaulted" in case:
            Path(folder, "group_vars").mkdir()
            Path(folder, "group_vars/all.yml").write_text(
                "hyperi_agent_config:\n  sink:\n    headers:\n      authorization: "
                + vaulted(core, folder, case["vaulted"]).replace("\n", "\n        "),
                encoding="utf-8",
            )
            check += ["--vault-password-file", "password"]
        done = subprocess.run(
            [*playbook(core), *check, *more, "-i", "hosts.yml", "play.yml"],
            cwd=folder, env=environment(folder), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=300, check=False,
        )  # fmt: skip
        steps = Path(folder, "steps")
        taken = steps.read_text().splitlines() if steps.exists() else []
    lines = [done.stdout + done.stderr, *(f"STEP {step}" for step in taken)]
    return done.returncode, "\n".join(lines)


@pytest.fixture(scope="module", params=CORES)
def results(request: pytest.FixtureRequest) -> dict[str, tuple[int, str]]:
    """Return every case's run on one ansible-core release, by the case's name."""
    every = CASES + OWN + WINDOWS
    # The first alone, so that the others find ansible-core in uv's cache.
    first = run(every[0], request.param)
    with ThreadPoolExecutor(3) as pool:
        rest = pool.map(lambda case: run(case, request.param), every[1:])
        return dict(zip([case["name"] for case in every], [first, *rest], strict=True))


@pytest.mark.parametrize("case", CASES + OWN, ids=lambda case: case["name"])
def test_a_host_gets_its_profiles_or_stops(
    case: dict[str, Any], results: dict[str, tuple[int, str]]
) -> None:
    """Each case gives the lists it names, or stops with its error."""
    code, output = results[case["name"]]
    if "error" in case:
        assert code == 2, output
        # Ansible wraps a long message.
        assert case["error"] in " ".join(output.split())
        return
    assert code == 0, output
    joined = json.loads(base64.b64decode(re.search(r"JOINED (\S+) END", output)[1]))
    wanted = {name: case[name] for name in LISTS if name in case}
    assert {name: joined[name] for name in wanted} == wanted
    assert case.get("text", "") in joined["text"]
    assert joined["config"].get("leave_out", []) == joined["leave_out"]


@pytest.mark.parametrize("case", WINDOWS, ids=lambda case: case["name"])
def test_a_windows_host_takes_the_steps_it_needs(
    case: dict[str, Any], results: dict[str, tuple[int, str]]
) -> None:
    """Each case takes its steps, passes the parameters it names, and says or fails with its text."""
    code, output = results[case["name"]]
    assert code == (2 if "error" in case else 0), output
    taken = [
        json.loads(step) for step in re.findall(r"^STEP (.+)$", output, re.MULTILINE)
    ]
    assert [step["Action"] for step in taken] == case["steps"], output
    said = " ".join(output.split())
    assert case.get("error", case.get("says", "")) in said
    if "hides" in case:
        # Ansible 2.22 prints a hidden reason itself as the task fails, before the rescue.
        _, rescue, ours = said.partition("Put the old config and service back")
        assert rescue
        assert case["hides"] not in ours
    wanted = case.get("given", {})
    acted = [step for step in taken if step["Action"] != "finish"][-1]
    # Newer releases of ansible-core pass a boolean, which PowerShell makes text.
    assert {name: str(acted[name]) for name in wanted} == wanted
    for step in taken:
        if step["Action"] == "install":
            assert step["Downloads"] == "https://downloads.hyperi.io/hyperi-agent"
            assert step["Version"] == case.get("vars", {}).get(
                "hyperi_agent_version", ""
            )
        if step["Action"] == "configure":
            config = step["Config"].encode()
            sha1 = hashlib.sha1(config, usedforsecurity=False).hexdigest()
            assert sha1 == step["Sha1"]


@pytest.mark.parametrize("core", CORES)
@pytest.mark.parametrize(
    "answer", [{}, {"throws": "no", "restored": True}], ids=["works", "fails"]
)
def test_a_secret_stays_out_of_the_output(core: str, answer: dict[str, Any]) -> None:
    """The most detailed output doesn't show what the config holds."""
    case = {
        "answers": {"read": RUNS, "configure": answer},
        "vars": sink("https://a.example.com", headers={"authorization": SECRET}),
    }
    code, output = run(case, core, "-vvv", "--diff")
    said, configured = output.split("\nSTEP ", 1)
    assert code == (2 if answer else 0), said
    assert SECRET in configured
    assert SECRET not in said


def fleet(
    core: str, folder: Path, hosts: dict[str, Any], *more: str
) -> tuple[int, str]:
    """Run playbooks/fleet.yml as the installed collection has it, and return its exit code and output."""
    add_answers(str(folder))
    (folder / "ansible_collections/hyperi").mkdir()
    (folder / "ansible_collections/hyperi/agent").symlink_to(ROOT / "ansible")
    shared = {"hyperi_receiver_address": "receiver.example.com"}
    inventory = {"all": {"vars": shared, "children": hosts}}
    (folder / "hosts.yml").write_text(json.dumps(inventory), encoding="utf-8")
    done = subprocess.run(
        [*playbook(core), *more, "-i", "hosts.yml", "hyperi.agent.fleet"],
        cwd=folder, env=environment(str(folder)), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=300, check=False,
    )  # fmt: skip
    return done.returncode, " ".join((done.stdout + done.stderr).split())


@pytest.mark.parametrize(
    ("names", "checked", "silent", "more"),
    [
        ("web1,web2,web3,linux:db,!web5", 2, "web3, linux:db", ()),
        ("web3,linux:db", 0, "web3, linux:db", ()),
        ("web1,web2,web3,linux:db,!web5", 2, "web3, linux:db", ("--limit", "!web5")),
        ("null", 1, "web3", ()),
    ],
    ids=["two", "none", "limit", "a group called null"],
)
@pytest.mark.parametrize("core", CORES)
def test_the_fleet_play_checks_the_hosts_that_answer(
    core: str,
    names: str,
    checked: int,
    silent: str,
    more: tuple[str, ...],
    tmp_path: Path,
) -> None:
    """A check goes over every host asked for that answers, and ends with an error that names the others.

    web3 has no ssh and linux:db gives no shell. This machine is in the inventory as 127.0.0.1.
    """
    ssh = tmp_path / "ssh"
    ssh.write_text("#!/bin/sh\necho 'No shell available'\necho here\nexit 1\n")
    ssh.chmod(0o755)
    local = {"ansible_connection": "local", "ansible_become": False}
    hosts = {
        "web1": local,
        "web2": local,
        "web3": {"ansible_host": "127.0.0.1", "ansible_port": 1},
        "linux:db": {"ansible_ssh_executable": str(ssh)},
        "web5": local,
    }
    inventory = {
        "linux": {"hosts": hosts},
        "null": {"hosts": {"web1": {}, "web3": {}}},
        "control": {"hosts": {"127.0.0.1": local}},
    }
    picked = ("-e", f"hyperi_hosts={names}", *more)
    code, output = fleet(core, tmp_path, inventory, "--check", *picked)
    assert code == 2, output
    assert output.count("hyperi-agent (none) would become the newest") == checked
    assert f"These hosts didn't answer and are as they were: {silent}" in output
    assert ("linux:db doesn't answer" in output) == ("linux:db" in silent)


@pytest.mark.parametrize("group", ["windows", "ungrouped"])
@pytest.mark.parametrize("core", CORES)
def test_a_failed_host_stops_the_fleet_once_its_batch_is_done(
    core: str, group: str, tmp_path: Path
) -> None:
    """With the third of five hosts failing, the fourth is deployed and the fifth isn't touched.

    Each host keeps the settings its group gives it, those of `ungrouped` included.
    """
    works = {"read": RUNS, **WROTE}
    fails = {"read": RUNS, "configure": {"throws": "no", "restored": True}}
    hosts = {
        f"win{n}": {
            "ansible_connection": "local",
            "answers": fails if n == 3 else works,
        }
        for n in range(1, 6)
    }
    given: dict[str, Any] = {f"hyperi_profiles_{group}": ["iis"]}
    picked: tuple[str, ...] = ()
    if group == "ungrouped":
        given["hyperi_agent_os"] = "windows"
        picked = ("-e", "hyperi_hosts=ungrouped")
    code, output = fleet(
        core, tmp_path, {group: {"hosts": hosts, "vars": given}}, *picked
    )
    assert code == 2, output
    taken = [json.loads(line) for line in (tmp_path / "steps").read_text().splitlines()]
    last = {step["Host"]: step["Action"] for step in taken}
    assert [*last][:2] == ["win1", "win2"]
    assert last == {
        "win1": "finish",
        "win2": "finish",
        "win3": "configure",
        "win4": "finish",
    }
    configs = [step["Config"] for step in taken if step["Action"] == "configure"]
    assert len(configs) == 4
    assert all("iis" in config for config in configs)


@pytest.mark.parametrize("core", CORES)
def test_a_check_names_every_host_that_would_fail(core: str, tmp_path: Path) -> None:
    """A check changes nothing, so the first host's fault doesn't hide another's."""
    fails = {"ansible_connection": "local", "answers": {"read": {"throws": "no"}}}
    works = {"ansible_connection": "local", "answers": {"read": RUNS}}
    hosts = {"win1": fails, "win2": works, "win3": fails}
    code, output = fleet(core, tmp_path, {"windows": {"hosts": hosts}}, "--check")
    assert code == 2, output
    failed = {n: int(c) for n, c in re.findall(r"(win\d) : .*?failed=(\d)", output)}
    assert failed == {"win1": 1, "win2": 0, "win3": 1}, output


@pytest.mark.parametrize(
    ("names", "given", "says"),
    [
        (["web1", "web2"], {"hyperi_hosts": "web1"}, "The run has web2, which isn't"),
        (["web1", "ungrouped"], {}, "ungrouped is a group's name too"),
        (["web1", "a,b"], {}, "a,b has a comma"),
    ],
    ids=["hyperi_hosts in the inventory", "a group's name", "a comma"],
)
def test_the_fleet_play_stops_before_it_picks_the_wrong_hosts(
    names: list[str], given: dict[str, Any], says: str, tmp_path: Path
) -> None:
    """It calls no host when Ansible would read the inventory another way than its owner."""
    local = {"ansible_connection": "local", "ansible_become": False}
    linux = {"hosts": dict.fromkeys(names, local), "vars": given}
    code, output = fleet([*CORES][-1], tmp_path, {"linux": linux}, "--check")
    assert code == 2, output
    assert says in output
    assert "Call the host" not in output


class Host:
    """A host with systemd, in a folder that unix.sh and the stand-ins above work in."""

    def __init__(self, folder: Path, active: str, enabled: str) -> None:
        """Give it an agent that runs on OLD, or that the site stopped, kept from boot or masked."""
        self.folder = folder
        for name in ("bin", "etc", "state"):
            (folder / name).mkdir()
        for name, does in {**OTHERS, "systemctl": SYSTEMCTL}.items():
            script = does if name == "systemctl" else f"#!/bin/sh\n{does}\n"
            self.program(f"bin/{name}", script)
        self.program("hyperi-agent", "#!/bin/sh\necho hyperi-agent 0.6.6\n")
        self.put("active", f"{active}\n")
        self.put("enabled", "enabled\n" if enabled == "masked" else f"{enabled}\n")
        if enabled == "masked":
            self.put("masked", "")
        self.put("etc/agent.yaml", OLD)
        self.put("state/last-good-config.yaml", OLD)
        self.script = (ROLE / "files/unix.sh").read_text(encoding="utf-8")
        for real, here in FOLDERS.items():
            assert real in self.script
            self.script = self.script.replace(real, str(folder / here) if here else "")

    def put(self, name: str, text: str) -> None:
        (self.folder / name).write_text(text, encoding="utf-8")

    def program(self, name: str, text: str) -> None:
        self.put(name, text)
        (self.folder / name).chmod(0o755)

    def act(self, *given: str, config: str = "") -> tuple[int, str]:
        """Run one action of unix.sh, and return its exit code and output."""
        held = base64.b64encode(config.encode()).decode()
        sha1 = hashlib.sha1(config.encode(), usedforsecurity=False).hexdigest()
        set_first = f"hyperi_config={held}\nhyperi_sha1={sha1}\n" if config else ""
        self.put("unix.sh", set_first + self.script)
        path = f"{self.folder / 'bin'}:{os.environ['PATH']}"
        done = subprocess.run(
            ["/bin/sh", "unix.sh", *given],
            cwd=self.folder, env={**os.environ, "PATH": path}, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=60, check=False,
        )  # fmt: skip
        return done.returncode, done.stdout + done.stderr

    def read(self) -> dict[str, str]:
        """Return what `read` prints."""
        lines = self.act("read", "/none")[1].splitlines()
        return dict(line.split("=", 1) for line in lines)

    def state(self) -> tuple[str, ...]:
        """Return the service's state, how it starts, and the config, with what a run left beside it."""
        beside = sorted(path.name for path in (self.folder / "etc").iterdir())
        enabled = "masked" if (self.folder / "masked").exists() else "enabled"
        read = [(self.folder / name).read_text() for name in ("active", enabled)]
        return (*read, (self.folder / "etc/agent.yaml").read_text(), *beside)


@pytest.mark.skipif(sys.platform != "linux", reason="unix.sh asks uname for the OS")
@pytest.mark.parametrize("ends", ["fails", "cut", "lost"])
@pytest.mark.parametrize("asked", ["", "started", "stopped"])
@pytest.mark.parametrize("enabled", ["enabled", "disabled", "masked"])
@pytest.mark.parametrize("active", ["active", "inactive"])
def test_a_run_that_fails_leaves_the_service_as_it_was(
    active: str, enabled: str, asked: str, ends: str, tmp_path: Path
) -> None:
    """A run that fails, is cut short or loses the package is undone: the config, the service and its mask."""
    host = Host(tmp_path, active, enabled)
    before = host.state()
    off = enabled == "masked" or active == "inactive"
    held = str(asked == "stopped" or (not asked and off)).lower()
    given = ("configure", held, "false", str(asked == "started").lower())
    if ends == "lost":
        host.act("begin", held)
        (tmp_path / "hyperi-agent").unlink()
        host.put("active", "inactive\n")
        assert "The next run installs it" in host.act("putback", held)[1]
        # As the package's own scripts leave it.
        host.program("hyperi-agent", "#!/bin/sh\necho hyperi-agent 0.6.6\n")
        host.put("enabled", "enabled\n")
        if enabled != "masked":
            host.put("active", "active\n")
    elif ends == "cut":
        host.put("cut", "")
        host.act(*given, config=GOOD)
        (tmp_path / "cut").unlink(missing_ok=True)
    else:
        code, said = host.act(*given, config=BAD)
        assert ("undone=true" in said) == (code != 0) == (held == "false"), said
        if asked == "stopped":
            host.act("hold")
        if code == 0:
            host.act("putback", held)
    if ends != "fails":
        found = host.read()
        assert found["cut"] == "true"
        off = "true" in (found["blocked"], found["stopped"])
        code, said = host.act("configure", str(off).lower(), "false", "false", config=OLD)  # fmt: skip
        assert code == 0, said
        host.act("finish")
    assert host.state() == before


@pytest.mark.skipif(sys.platform != "linux", reason="unix.sh asks uname for the OS")
@pytest.mark.parametrize("has_one", [True, False], ids=["a second", "the first"])
def test_a_config_that_works_stays(has_one: bool, tmp_path: Path) -> None:
    """The service runs on it, and nothing of the run is left beside it."""
    host = Host(tmp_path, "active", "enabled")
    if not has_one:
        (tmp_path / "etc/agent.yaml").unlink()
    code, said = host.act("configure", "false", "false", "false", config=GOOD)
    assert code == 0, said
    assert "changed=true" in said
    assert host.act("finish")[0] == 0
    assert host.state() == ("active\n", "enabled\n", GOOD, "agent.yaml")


@pytest.mark.skipif(sys.platform != "linux", reason="unix.sh asks uname for the OS")
@pytest.mark.parametrize("active", ["active", "inactive"])
def test_a_first_config_that_goes_again_leaves_the_service_to_the_next_run(
    active: str, tmp_path: Path
) -> None:
    """The service isn't taken for one the site stopped, and one that ran without the config still does."""
    host = Host(tmp_path, active, "enabled")
    (tmp_path / "etc/agent.yaml").unlink()
    (tmp_path / "state/last-good-config.yaml").unlink()
    host.put("cut", "")
    host.act("configure", "false", "false", "false", config=GOOD)
    (tmp_path / "cut").unlink(missing_ok=True)
    found = host.read()
    assert (found["cut"], found["stopped"]) == ("true", "false")
    code, said = host.act("configure", "false", "false", "false", config=BAD)
    assert code != 0
    assert "The first config is gone again." in said
    assert (tmp_path / "active").read_text() == f"{active}\n"
    assert not (tmp_path / "etc/agent.yaml").exists()


def test_a_first_config_goes_after_the_service_has_stopped(tmp_path: Path) -> None:
    """OpenRC refuses to stop an agent up to 0.6.5 that has no config."""
    whole = (ROLE / "files/unix.sh").read_text(encoding="utf-8")
    function = re.search(r"^drop_first\(\) \{.*?^\}", whole, re.M | re.S)[0]
    (tmp_path / "agent.yaml").write_text(OLD, encoding="utf-8")
    script = f"""
init=openrc service=hyperi-agent config=agent.yaml state=state
PATH=.:$PATH
{function}
drop_first false"""
    (tmp_path / "rc-service").write_text('#!/bin/sh\n[ -e agent.yaml ] && echo "$*"\n')
    (tmp_path / "rc-service").chmod(0o755)
    done = subprocess.run(
        ["/bin/sh", "-euc", script], cwd=tmp_path, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60, check=True,
    )  # fmt: skip
    assert done.stdout == "hyperi-agent stop\n"
    assert not (tmp_path / "agent.yaml").exists()


@pytest.mark.parametrize(
    ("name", "text", "is_shared"),
    [
        ("hyperi-agent.list", "deb https://downloads.hyperi.io/x", False),
        ("site.list", "deb [signed-by=/k/hyperi-packages.asc] https://mirror/x", True),
        ("site.list", "deb https://mirror/x", False),
    ],
)
def test_another_repo_entry_keeps_the_packaging_key(
    name: str, text: str, is_shared: bool, tmp_path: Path
) -> None:
    """The role reads only what the function prints, so a tool's own complaint breaks it."""
    whole = (ROLE / "files/unix.sh").read_text(encoding="utf-8")
    function = re.search(r"^key_is_shared\(\) \{.*?^\}", whole, re.M | re.S)[0]
    entries = tmp_path / "apt/sources.list.d"
    entries.mkdir(parents=True)
    (entries / name).write_text(text + "\n", encoding="utf-8")
    # BusyBox's grep takes only these.
    (tmp_path / "grep").write_text(
        '#!/bin/sh\ncase "$*" in *--*) echo "unrecognized option"; exit 1 ;; esac\n'
        'PATH=${PATH#*:} exec grep "$@"\n'
    )
    (tmp_path / "grep").chmod(0o755)
    function = function.replace("/etc/", f"{tmp_path}/")
    script = f"PATH={tmp_path}:$PATH\n{function}\nkey_is_shared"
    done = subprocess.run(
        ["/bin/sh", "-uc", script], capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60, check=False,
    )  # fmt: skip
    assert ((done.returncode == 0), done.stdout) == (is_shared, "")


@pytest.mark.parametrize(
    ("config", "says"),
    [
        ('state_dir: "/srv/site" # ours', "The config's state_dir, /srv/site, stays."),
        ('# Ansible\n{\n  "state_dir": "/srv/a b",\n  "x": 1\n}', "state_dir, /srv/a b, stays."),
        ('{\n  "state_dir": "/var/lib/hyperi-agent"\n}', ""),
        ('{\n  "sink": {\n    "state_dir": "/srv/site"\n  }\n}', ""),
    ],
)  # fmt: skip
def test_an_uninstall_names_the_state_folder_a_config_moved(
    config: str, says: str, tmp_path: Path
) -> None:
    """The uninstall finds it in a config written by hand and in the JSON the role writes."""
    whole = INSTALLER.read_text(encoding="utf-8")
    function = re.search(r"^name_moved_state\(\) \{.*?^\}", whole, re.M | re.S)[0]
    (tmp_path / "agent.yaml").write_text(config + "\n", encoding="utf-8")
    script = f"{function}\nname_moved_state agent.yaml /var/lib/hyperi-agent"
    done = subprocess.run(
        ["/bin/sh", "-euc", script], cwd=tmp_path, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60, check=True,
    )  # fmt: skip
    assert says in done.stdout and bool(says) == bool(done.stdout)


def test_windows_trusts_the_key_that_signs_the_feed() -> None:
    """The role's script for Windows holds the installer's update key."""
    script = (ROLE / "files/windows.ps1").read_text()
    held = re.search(r"^\$UpdateKey = '([^']+)'", script, re.MULTILINE)[1]
    assert held == (ROOT / "installer/update-key.txt").read_text().strip()


@pytest.mark.parametrize("core", CORES)
def test_every_host_of_the_example_inventory_gets_its_profiles(
    core: str, tmp_path: Path
) -> None:
    """A host in several groups gets what each one names."""
    play = json.dumps([{**PLAY[0], "connection": "local"}])
    (tmp_path / "play.yml").write_text(play, encoding="utf-8")
    env = {
        **os.environ,
        "ANSIBLE_ROLES_PATH": str(ROLE.parent),
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_HOME": str(tmp_path),
    }
    hosts = str(SHARED / "inventory/hosts.yml")
    done = subprocess.run(
        [*playbook(core), "--check", "-i", hosts, "play.yml"],
        cwd=tmp_path, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=300, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    found = {
        host: set(json.loads(base64.b64decode(joined))["profiles"])
        for host, joined in re.findall(
            r"ok: \[(\S+)\] => \{\s+\"msg\": \"JOINED (\S+) END", done.stdout
        )
    }
    assert found == {
        "web01.example.com": {"high", "web"},
        "iis01.example.com": {"high", "web"},
        "ns01.example.com": {"low", "dns"},
        "dc01.example.com": {"low", "dns"},
        "mac01.example.com": {"low", "developer"},
    }


@pytest.mark.parametrize("path", copies(), ids=lambda path: str(path.relative_to(ROOT)))
def test_a_copy_equals_its_source(path: Path) -> None:
    """A copied file is what its source makes it."""
    assert path.read_bytes() == copies()[path], (
        "run: uv run scripts/test_ansible.py --write"
    )


def test_the_argument_specs_declare_every_default() -> None:
    """Both ways into the role take the same settings, each with its default."""
    specs = load(ROLE / "meta/argument_specs.yml")["argument_specs"]
    assert specs["main"] == specs["check"]
    defaults = load(ROLE / "defaults/main.yml")
    # Worked out from the host's groups, which a spec can't say.
    assert "linux_legacy" in defaults.pop("hyperi_agent_os")
    options = specs["main"]["options"]
    assert "default" not in options.pop("hyperi_agent_os")
    assert {name: option["default"] for name, option in options.items()} == defaults


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        for target, content in copies().items():
            target.write_bytes(content)
        sys.exit()
    sys.exit(pytest.main(["-q", *sys.argv[1:], __file__]))
