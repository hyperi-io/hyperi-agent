# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0"]
# ///
# Project:   hyperi-agent
# File:      scripts/test_install_key.py
# Purpose:   Tests that install.sh installs no key but the one it carries
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_install_key.py
"""Tests for the repo key check in installer/linux/install.sh."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

INSTALL = Path(__file__).parent.parent / "installer" / "linux" / "install.sh"
CARRIED = "R09PRA==\nS0VZ"


def armor(body: str, empty: str = "", end: str = "\n") -> str:
    """Return body as an armored key, with empty as the line before it."""
    begin, tail = "PGP PUBLIC KEY BLOCK-----", "=c3Vt"
    lines = [f"-----BEGIN {begin}", empty, body, tail, f"-----END {begin}", ""]
    return "\n".join(lines).replace("\n", end)


@pytest.mark.parametrize(
    ("served", "installs"),
    [
        (armor(CARRIED), True),
        (armor(CARRIED, end="\r\n"), True),
        (armor("RVZJTA=="), False),
        (armor(CARRIED) + armor("RVZJTA=="), False),
        (armor("RVZJTA==") + armor(CARRIED), False),
        # gpg starts a body after each of these, so it would read both keys.
        (armor("RVZJTA==", empty="\r") + "\n" + armor(CARRIED), False),
        (armor("RVZJTA==", empty=" ") + "\n" + armor(CARRIED), False),
        (armor("RVZJTA==", empty="\t") + "\n" + armor(CARRIED), False),
    ],
)
def test_only_the_carried_key_is_installed(
    served: str, installs: bool, tmp_path: Path
) -> None:
    """A served file with any other key in it stops the install."""
    check = re.search(
        r"^repo_key\(\) \{\n.*?^\}\n",
        INSTALL.read_text(encoding="utf-8"),
        re.MULTILINE | re.DOTALL,
    )
    assert check is not None
    (tmp_path / "served.asc").write_bytes(served.encode())
    script = (
        'set -eu\nwork=$PWD/work keys=$PWD\nmkdir work\nget() { cp "$1" "$2"; }\n'
        f'die() {{ echo "$1" >&2; exit 1; }}\n{check[0]}repo_key served.asc "$PWD/installed" "$1"\n'
    )
    run = subprocess.run(
        ["sh", "-c", script, "sh", CARRIED],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert (run.returncode == 0) is installs, run.stderr
    assert (tmp_path / "installed").exists() is installs


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
