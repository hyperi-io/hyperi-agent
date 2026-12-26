#!/usr/bin/env python3
# Project:   hyperi-agent
# File:      scripts/gen_instr_fixture.py
# Purpose:   Write or check the instr bench's fixtures and the digest each arm returns
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
"""Write benches/instr/fixtures and benches/instr/digests.rs.

The seed is fixed, so every run writes the same bytes. Changing them restarts every
arm's baseline. The digests are worked out here, so a bench that gets its answer wrong
can't agree with itself.

    scripts/gen_instr_fixture.py            # rewrite the files
    scripts/gen_instr_fixture.py --check    # fail when a committed file differs
"""

import argparse
import json
import random
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

INSTR = Path(__file__).resolve().parent.parent / "benches/instr"
MASK = (1 << 64) - 1
STEP = 0x517CC1B727220A95
LINES = 64
LEVELS = ("debug", "info", "info", "info", "warn", "error")
WORD_COUNTS = (6, 9, 14, 24, 60)
WORDS = (
    *("request", "completed", "upstream", "timeout", "retry", "backoff", "session"),
    *("accepted", "rejected", "cache", "miss", "hit", "write", "flush", "segment"),
    *("partition", "offset", "consumer", "handshake", "renewed", "queue", "drained"),
)


@dataclass(frozen=True, slots=True)
class Line:
    """One log line, and what each arm leaves of it.

    Attributes:
        level: The line's level.
        text: The line as written.
        secrets: The line with a password masked.
        scrubbed: The line with a password or an address masked.
        masked: The line with its request id masked.

    """

    level: str
    text: str
    secrets: str
    scrubbed: str
    masked: str


def build_line(rng: random.Random, place: int) -> Line:
    """Return the line at `place`: one in 8 has an address, one in 8 a password."""
    level = rng.choice(LEVELS)
    words = " ".join(rng.choice(WORDS) for _ in range(rng.choice(WORD_COUNTS)))
    request = f"{rng.getrandbits(48):012x}"
    found = secrets = scrubbed = ""
    if place % 8 == 3:
        found = secrets = " for jo.citizen@corp.internal"
        scrubbed = " for [EMAIL_REDACTED]"
    elif place % 8 == 6:
        found = " password=hunter2"
        secrets = scrubbed = " password=[CREDENTIAL_FIELD_REDACTED]"
    pid = rng.randrange(400, 30000)
    head = f"2026-12-11T10:00:{place % 60:02d}Z {level.upper()} app[{pid}]:"
    tail = f"took {rng.randrange(1, 900)} ms"

    def text(request: str, found: str) -> str:
        return f"{head} request_id={request} {words}{found} {tail}"

    return Line(
        level=level,
        text=text(request, found),
        secrets=text(request, secrets),
        scrubbed=text(request, scrubbed),
        masked=text("***", found),
    )


def build_record(line: Line, place: int, offset: int) -> dict[str, Any]:
    """Return the agent's record of `line`, its keys in the order the agent writes."""
    return {
        "id": f"{place:032x}",
        "time": None,
        "collected": "2026-12-11T10:01:05Z",
        "host": {"name": "web-01", "os": "linux"},
        "agent": {"version": "0.0.0", "id": "bench"},
        "source": {"type": "file", "name": "logs"},
        "stream": "file:logs:1-1",
        "seq": place + 1,
        "event": {
            "level": line.level,
            "message": line.text,
            "offset": offset,
            "path": "/var/log/app/app.log",
        },
    }


def outcome(text: str) -> int:
    """Return what one line adds to a digest, as records.rs `outcome` does."""
    raw = text.encode()
    return len(raw) ^ raw[0] << 16 ^ raw[-1] << 24


def digest(outcomes: Iterable[int]) -> int:
    """Return the outcomes folded in order, as records.rs `Digest` folds them."""
    total = STEP
    for one in outcomes:
        rotated = (total << 5 | total >> 59) & MASK
        total = (rotated ^ one) * STEP & MASK
    return total


def sudo_text(text: str) -> str:
    """Return `text` as a line of sudo's, as w3.rs `sudo_records` rewrites it."""
    return text.replace(" app[", " sudo[").replace(
        "request_id=", "USER=root ; COMMAND="
    )


def attribute_bytes(record: Mapping[str, Any]) -> int:
    """Return the length of the names and values of a record's OTLP attributes."""
    event = record["event"]
    attributes = {
        "severity": event["level"],
        "log.record.uid": record["id"],
        "hyperi.collected": record["collected"],
        "hyperi.agent.version": record["agent"]["version"],
        "hyperi.source.type": record["source"]["type"],
        "hyperi.source.name": record["source"]["name"],
        "hyperi.stream": record["stream"],
        "hyperi.seq": str(record["seq"]),
        "event.level": event["level"],
        "event.offset": str(event["offset"]),
        "event.path": event["path"],
    }
    return sum(len(name) + len(value) for name, value in attributes.items())


def digests_rs(
    lines: list[Line], records: list[dict[str, Any]], payloads: list[str]
) -> str:
    """Return digests.rs for the fixture."""
    messages = digest(outcome(line.text) for line in lines)
    kept = digest(outcome(line.text) for line in lines if line.level != "debug")
    entries = digest(
        outcome(record["event"]["message"]) ^ attribute_bytes(record) << 32
        for record in records
    )
    labelled = digest(
        value
        for line in lines
        for value in (outcome(sudo_text(line.text)), *b"T1548T1548.003")
    )
    values = (
        ("LINES", "Every line of the file.", messages),
        ("MESSAGES", "Every record's message.", messages),
        (
            "SECRETS",
            "The messages with each password masked.",
            digest(outcome(line.secrets) for line in lines),
        ),
        (
            "SCRUBBED",
            "The messages with each password and address masked.",
            digest(outcome(line.scrubbed) for line in lines),
        ),
        ("KEPT", "The messages above debug level.", kept),
        (
            "MASKED",
            "The messages with each request id masked.",
            digest(outcome(line.masked) for line in lines),
        ),
        (
            "LABELLED",
            "Each message as a line of sudo's, then the ids it is labelled with.",
            labelled,
        ),
        ("PAYLOADS", "Every record as JSON.", digest(map(outcome, payloads))),
        ("ENTRIES", "Every message and the size of its OTLP attributes.", entries),
    )
    out = [
        "// Project:   hyperi-agent",
        "// File:      benches/instr/digests.rs",
        "// Purpose:   The digest each arm returns, worked out from the fixture alone",
        "// Language:  Rust",
        "//",
        "// License:   Apache-2.0",
        "// Copyright: (c) 2026 HYPERI PTY LIMITED",
        "",
        "//! Written by `scripts/gen_instr_fixture.py`, never by hand.",
    ]
    for name, doc, value in values:
        text = f"{value:016x}"
        grouped = "_".join(text[at : at + 4] for at in range(0, 16, 4))
        out += ["", f"/// {doc}", f"pub const {name}: u64 = 0x{grouped};"]
    return "\n".join(out) + "\n"


def files() -> dict[Path, str]:
    """Return the text of every file this script writes."""
    rng = random.Random(20261223)  # noqa: S311 -- a fixed seed, not a secret
    lines = [build_line(rng, place) for place in range(LINES)]
    records = []
    offset = 0
    for place, line in enumerate(lines):
        records.append(build_record(line, place, offset))
        offset += len(line.text) + 1
    payloads = [json.dumps(record, separators=(",", ":")) for record in records]
    fixtures = {
        "lines.txt": [line.text for line in lines],
        "records.jsonl": payloads,
        "secrets.txt": [line.secrets for line in lines],
        "scrubbed.txt": [line.scrubbed for line in lines],
        "kept.txt": [line.text for line in lines if line.level != "debug"],
        "masked.txt": [line.masked for line in lines],
    }
    out = {
        INSTR / "fixtures" / name: "\n".join(body) + "\n"
        for name, body in fixtures.items()
    }
    out[INSTR / "digests.rs"] = digests_rs(lines, records, payloads)
    return out


def main() -> int:
    """Write the files, or with --check return 1 when a committed one differs."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument(
        "--check", action="store_true", help="write nothing, fail on a difference"
    )
    check = parser.parse_args().check
    stale = 0
    for path, text in files().items():
        if not check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            sys.stderr.write(f"{path}: differs from what this script writes\n")
            stale = 1
    return stale


if __name__ == "__main__":
    sys.exit(main())
