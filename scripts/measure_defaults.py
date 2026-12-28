# /// script
# requires-python = ">=3.15"
# dependencies = ["PyYAML==6.0.5"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/measure_defaults.py
# Purpose:   Measures each distribution's stock TLS settings again and compares them with the table
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/measure_defaults.py [--only ubuntu,alpine]
"""Compares compliance/defaults/linux.yaml with the ClientHello each library sends.

Each row's container image connects to a socket of this script, with the row's config and the
command line client of its library. The client's package brings the newest patch release, so a
difference can be a change the distribution made. Needs Docker on Linux and the package mirrors.
"""

import argparse
import contextlib
import dataclasses
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from collections.abc import Iterator, Sequence
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "compliance/defaults/linux.yaml"
NAMES = ROOT / "compliance/names.yaml"
# The signals of RFC 5746 and RFC 7507 stand among the suites.
SIGNALS = {0x00FF, 0x5600}
HOST = "host.docker.internal"
INSTALL = """\
if command -v apk; then apk add -q openssl gnutls-utils
elif command -v apt-get; then apt-get -qq update; apt-get -qq install -y openssl gnutls-bin
elif command -v zypper; then zypper -q -n install openssl gnutls
else dnf -q -y install openssl gnutls-utils
fi >/dev/null
"""
CLIENTS = {
    "os-openssl": "OPENSSL_CONF=/rows/{row} openssl s_client -connect {host}:{port}",
    "os-gnutls": "GNUTLS_SYSTEM_PRIORITY_FILE=/rows/{row} gnutls-cli --insecure -p {port} {host}",
}
# How long one image may take to install its clients and run them.
IMAGE_SECS = 600


@dataclasses.dataclass(frozen=True, slots=True)
class Row:
    """One row of the table, with the library it is for."""

    target: str
    values: dict

    @property
    def name(self) -> str:
        """Return what a person knows the row by."""
        settings = len(self.values["config"])
        release = f"{self.values['os'][-1]} {self.values['version']}"
        return f"{self.target} {release} with {settings} settings"


def openssl_config(lines: Sequence[str]) -> str:
    """Return an openssl.cnf where every program starts with `lines`."""
    if not lines:
        return ""
    head = "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n"
    return head + "\n".join(lines) + "\n"


def gnutls_config(lines: Sequence[str]) -> str:
    """Return a GnuTLS system config with each of `lines` in the section it is for."""
    sections: dict[str, list[str]] = {"global": [], "priorities": [], "overrides": []}
    for line in lines:
        key = line.split("=")[0].strip()
        if key == "override-mode":
            sections["global"].append(line)
        else:
            sections["priorities" if key.isupper() else "overrides"].append(line)
    used = {name: own for name, own in sections.items() if own}
    return "".join("\n".join([f"[{name}]", *own, ""]) for name, own in used.items())


CONFIGS = {"os-openssl": openssl_config, "os-gnutls": gnutls_config}


def numbers(data: bytes) -> list[int]:
    """Return the 16-bit numbers in `data`."""
    return [int.from_bytes(data[at : at + 2]) for at in range(0, len(data), 2)]


def extensions(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield each extension's number and body."""
    while data:
        kind, length = numbers(data[:4])
        yield kind, data[4 : 4 + length]
        data = data[4 + length :]


def offered(hello: bytes) -> dict[str, list[int]]:
    """Return the numbers a ClientHello offers, by the table's name for each list."""
    # The record and handshake headers, the version and the random come first.
    at = 5 + 4 + 2 + 32
    at += 1 + hello[at]
    end = at + 2 + int.from_bytes(hello[at : at + 2])
    suites = numbers(hello[at + 2 : end])
    held = dict(extensions(hello[end + 1 + hello[end] + 2 :]))
    return {
        "versions": numbers(held.get(43, b"\0")[1:]),
        "ciphers": [suite for suite in suites if suite not in SIGNALS],
        "groups": numbers(held.get(10, b"\0\0")[2:]),
        "signatures": numbers(held.get(13, b"\0\0")[2:]),
    }


def first_record(server: socket.socket) -> bytes:
    """Return the first TLS record a client sends, or nothing where it sends none whole."""
    client, _ = server.accept()
    with client:
        client.settimeout(10)
        data = b""
        while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5]):
            more = client.recv(16384)
            if not more:
                return b""
            data += more
        return data


def run_image(image: str, folder: str, script: str) -> None:
    """Run `script` in a container of `image`, with `folder` at /rows.

    Raises:
        RuntimeError: The container failed, with the end of what it said.
    """
    name = f"measure-defaults-{uuid.uuid4().hex}"
    args = ["run", "--rm", "--name", name, "--platform", "linux/amd64", "--user", "0"]
    args += ["--add-host", f"{HOST}:host-gateway", "-v", f"{folder}:/rows:ro"]
    try:
        ran = subprocess.run(  # noqa: S603
            ["docker", *args, "--entrypoint", "sh", image, "-c", script],  # noqa: S607
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=IMAGE_SECS,
            check=False,
        )
    finally:
        # Out of time or interrupted, only the docker command ends and its container runs on.
        remove = ["docker", "rm", "-f", name]
        subprocess.run(remove, capture_output=True, check=False)  # noqa: S603
    if ran.returncode != 0:
        raise RuntimeError(ran.stderr.strip()[-400:] or "its container failed")


def hellos(image: str, rows: Sequence[Row]) -> list[bytes]:
    """Return the ClientHello each of `rows` gives in `image`, empty where none came."""
    found = [b""] * len(rows)
    # The container reaches the host on Docker's bridge.
    servers = [socket.create_server(("0.0.0.0", 0)) for _ in rows]  # noqa: S104
    ports = [server.getsockname()[1] for server in servers]

    def listen(at: int) -> None:
        try:
            found[at] = first_record(servers[at])
        except OSError as error:
            print(f"{rows[at].name}: {error}", file=sys.stderr)

    threads = [
        threading.Thread(target=listen, args=(at,), daemon=True)
        for at in range(len(rows))
    ]
    for thread in threads:
        thread.start()
    try:
        with tempfile.TemporaryDirectory() as folder:
            Path(folder).chmod(0o755)
            script = ["set -e", INSTALL]
            for at, row in enumerate(rows):
                config = CONFIGS[row.target](row.values["config"])
                path = Path(folder, str(at))
                path.write_text(config, encoding="utf-8", newline="\n")
                client = CLIENTS[row.target].format(row=at, host=HOST, port=ports[at])
                script.append(f"{client} </dev/null >/dev/null 2>&1 || true")
            run_image(image, folder, "\n".join(script))
    finally:
        for thread, port, server in zip(threads, ports, servers, strict=True):
            if thread.is_alive():
                # A client that never came leaves its thread waiting for one.
                with contextlib.suppress(OSError):
                    socket.create_connection(("127.0.0.1", port), timeout=5).close()
            thread.join(timeout=30)
            server.close()
    return found


def differences(row: Row, hello: bytes, names: dict) -> list[str]:
    """Return the lines on each list of `row` that `hello` doesn't agree with."""
    if not hello:
        return ["no ClientHello came"]
    try:
        lists = offered(hello)
    except (IndexError, ValueError):
        return ["what came is no ClientHello"]
    lines = []
    for axis, codes in lists.items():
        by_code = {int(own["code"], 16): name for name, own in names[axis].items()}
        measured = [by_code.get(code, f"0x{code:04X}") for code in codes]
        given = row.values[axis]
        if measured != given:
            lines += [f"{axis} in the table: {' '.join(given)}"]
            lines += [f"{axis} measured:     {' '.join(measured)}"]
    return lines


def main() -> int:
    """Measure every row and return 1 where one differs."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--only", default="", help="IDs of the distributions to measure"
    )
    only = {name.strip() for name in parser.parse_args().only.split(",")} - {""}
    if shutil.which("docker") is None:
        print("docker is not on PATH, and each row is measured in a container")
        return 2
    names = yaml.safe_load(NAMES.read_text(encoding="utf-8"))
    table = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
    images: dict[str, list[Row]] = {}
    known: set[str] = set()
    for target, held in table["targets"].items():
        for values in held["rows"]:
            known.update(values["os"])
            if not only or only.intersection(values["os"]):
                images.setdefault(values["where"], []).append(Row(target, values))
    if only - known:
        parser.error(f"no row is for {', '.join(sorted(only - known))}")
    bad = 0
    for image, rows in images.items():
        try:
            found = hellos(image, rows)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            print(f"FAIL {image}: {error}", flush=True)
            bad += len(rows)
            continue
        for row, hello in zip(rows, found, strict=True):
            lines = differences(row, hello, names)
            bad += bool(lines)
            print(
                f"{'FAIL' if lines else 'ok'} {row.name}",
                *lines,
                sep="\n  ",
                flush=True,
            )
    print(f"{sum(map(len, images.values()))} rows, {bad} not as measured")
    return int(bad > 0)


if __name__ == "__main__":
    sys.exit(main())
