# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_release_assets.py
# Purpose:   Tests scripts/release_assets.py on a folder of small built files
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_release_assets.py
"""Tests for scripts/release_assets.py."""

import re
import sys
import zipfile
from pathlib import Path

import pytest

import release_assets

VERSION = "1.2.3"

# What the packaging jobs call each file, and the name the release gives it.
NAMES = {
    "linux/hyperi-agent_amd64.deb": "hyperi-agent_1.2.3_amd64.deb",
    "linux/hyperi-agent_arm64.deb": "hyperi-agent_1.2.3_arm64.deb",
    "linux/hyperi-agent.x86_64.rpm": "hyperi-agent-1.2.3.x86_64.rpm",
    "linux/hyperi-agent.aarch64.rpm": "hyperi-agent-1.2.3.aarch64.rpm",
    "linux/hyperi-agent_x86_64.apk": "hyperi-agent-1.2.3-x86_64.apk",
    "linux/hyperi-agent_aarch64.apk": "hyperi-agent-1.2.3-aarch64.apk",
    "linux/hyperi-agent-linux-x86_64.tar.gz": "hyperi-agent-1.2.3-linux-x86_64.tar.gz",
    "linux/hyperi-agent-linux-aarch64.tar.gz": "hyperi-agent-1.2.3-linux-aarch64.tar.gz",
    "linux/hyperi-agent-linux-x86_64.cdx.json": "hyperi-agent-1.2.3-linux-x86_64.cdx.json",
    "linux/hyperi-agent-linux-aarch64.cdx.json": "hyperi-agent-1.2.3-linux-aarch64.cdx.json",
    "macos/hyperi-agent-macos-aarch64.tar.gz": "hyperi-agent-1.2.3-macos-aarch64.tar.gz",
    "macos/hyperi-agent-macos-aarch64.cdx.json": "hyperi-agent-1.2.3-macos-aarch64.cdx.json",
    "windows/hyperi-agent-1.2.3.msi": "hyperi-agent-1.2.3.msi",
    "ansible/hyperi-agent-1.2.3.tar.gz": "hyperi-agent-1.2.3-ansible.tar.gz",
    "windows/hyperi-agent-1.2.3.cdx.json": "hyperi-agent-1.2.3-windows-x86_64.cdx.json",
}

# Written out, as a file missing from the script's own list has to fail here.
POLICY_FILES = [
    "admx/hyperi-agent.admx",
    "admx/en-US/hyperi-agent.adml",
    "jamf/io.hyperi.agent.json",
    "jamf/io.hyperi.agent.example.mobileconfig",
]


@pytest.fixture
def built(tmp_path: Path) -> Path:
    """Return a built dir where each file holds its own path."""
    root = tmp_path / "built"
    names = [*NAMES]
    names += [f"policy/{name}" for name in POLICY_FILES]
    # A file of the MSI artifact that no release carries.
    names.append("windows/hyperi-agent-1.2.4.msi")
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")
        path.chmod(0o644)
    return root


def run(monkeypatch: pytest.MonkeyPatch, *args: Path | str) -> int:
    """Run the script with args."""
    argv = ["release_assets.py", VERSION, *map(str, args)]
    monkeypatch.setattr(sys, "argv", argv)
    return release_assets.main()


def test_every_file_is_carried_once_and_every_link_names_one(
    built: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each file has its own content, and the table links to all but the SBOMs."""
    out, notes = tmp_path / "out", tmp_path / "notes.md"
    assert run(monkeypatch, built, out, "--notes", notes) == 0
    carried = {path.name for path in out.iterdir()}
    templates = "hyperi-agent-1.2.3-policy-templates.zip"
    assert carried == {*NAMES.values(), templates}
    for built_name, name in NAMES.items():
        assert (out / name).read_text(encoding="utf-8") == built_name
    table = notes.read_text(encoding="utf-8")
    linked = re.findall(r"/download/v1\.2\.3/([^)]+)\)", table)
    assert sorted(linked) == sorted(n for n in carried if not n.endswith(".cdx.json"))


def test_the_policy_templates_unpack_as_files_anyone_may_read(
    built: Path, tmp_path: Path
) -> None:
    """Each entry keeps its folder and its mode."""
    release_assets.collect(VERSION, built, tmp_path / "out")
    path = tmp_path / "out" / release_assets.templates_name(VERSION)
    with zipfile.ZipFile(path) as archive:
        modes = {i.filename: i.external_attr >> 16 & 0o777 for i in archive.infolist()}
    assert modes == dict.fromkeys(POLICY_FILES, 0o644)


@pytest.mark.parametrize(
    "gone", ["macos/hyperi-agent-macos-aarch64.tar.gz", "policy/admx/hyperi-agent.admx"]
)
def test_a_file_that_was_not_built_stops_the_release(
    gone: str,
    built: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The error names the file."""
    (built / gone).unlink()
    assert run(monkeypatch, built, tmp_path / "out") == 1
    assert gone in capsys.readouterr().err


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
