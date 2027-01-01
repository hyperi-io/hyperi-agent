# /// script
# requires-python = ">=3.15"
# dependencies = ["pytest==9.2.0"]
# [tool.uv]
# exclude-newer = "7 days"
# ///
# Project:   hyperi-agent
# File:      scripts/test_web.py
# Purpose:   Tests scripts/web.py against a local server that fails
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
#
# Usage: uv run scripts/test_web.py
"""Tests for scripts/web.py."""

import http.client
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import web

# An answer that closes the connection with no status line.
LOST = 0


class Failing(HTTPServer):
    """A server that gives its answers in order, then 200 to the rest."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.answers: list[int] = []
        self.retry_after = ""
        self.asked = 0


class Handler(BaseHTTPRequestHandler):
    """Gives the next status, or for `LOST` closes with no status line."""

    def do_GET(self) -> None:
        """Answer one request."""
        self.server.asked += 1
        status = self.server.answers.pop(0) if self.server.answers else 200
        if status == LOST:
            return
        self.send_response(status)
        if self.server.retry_after:
            self.send_header("Retry-After", self.server.retry_after)
        self.end_headers()
        self.wfile.write(b"body")


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[Failing]:
    """Return a server on this host, with no wait between tries."""
    monkeypatch.setattr(web, "WAITS", (0,) * len(web.WAITS))
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with Failing() as failing:
        thread = threading.Thread(target=failing.serve_forever, args=(0.01,))
        thread.start()
        yield failing
        failing.shutdown()
        thread.join()


def ask(server: Failing) -> bytes:
    """Return what the script reads from the server."""
    url = f"http://127.0.0.1:{server.server_port}/"
    return web.retry(urllib.request.Request(url))  # noqa: S310


@pytest.mark.parametrize("answers", [[], [503], [500, LOST, 504], [429, 429]])
def test_a_fault_that_passes_gives_the_body(
    answers: list[int], server: Failing
) -> None:
    """Each fault costs one more try."""
    server.answers = [*answers]
    assert ask(server) == b"body"
    assert server.asked == len(answers) + 1


@pytest.mark.parametrize(
    ("answer", "tries"),
    [
        (404, 1),
        (403, 1),
        (429, len(web.WAITS) + 1),
        (503, len(web.WAITS) + 1),
    ],
)
def test_a_fault_that_stays_is_raised(answer: int, tries: int, server: Failing) -> None:
    """An answer below 500 but a 429 is final, and the others after every wait."""
    server.answers = [answer] * 9
    with pytest.raises(urllib.error.HTTPError) as raised:
        ask(server)
    assert (raised.value.code, server.asked) == (answer, tries)


def test_a_403_that_says_when_to_ask_again_is_a_rate_limit(server: Failing) -> None:
    """A 403 with no such header is final."""
    server.answers, server.retry_after = [403], "0"
    assert ask(server) == b"body"
    assert server.asked == 2


@pytest.mark.parametrize(
    ("told", "waits"),
    [
        ("", [2]),
        ("1", [2]),
        ("3 ", [3]),
        ("Wed, 30 Dec 2026 00:00:00 GMT", [2]),
        (str(web.MOST_WAIT), [web.MOST_WAIT]),
        (str(web.MOST_WAIT + 1), []),
    ],
)
def test_a_429_is_asked_again_when_it_says(
    told: str, waits: list[int], server: Failing, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It waits the longer of its own time and the server's, and never too long."""
    slept: list[int] = []
    monkeypatch.setattr(web, "WAITS", (2,))
    monkeypatch.setattr(web.time, "sleep", slept.append)
    server.answers, server.retry_after = [429], told
    if waits:
        assert ask(server) == b"body"
    else:
        with pytest.raises(urllib.error.HTTPError):
            ask(server)
    assert slept == waits


def test_a_connection_lost_each_time_is_raised(server: Failing) -> None:
    """The last error comes through."""
    server.answers = [LOST] * 9
    with pytest.raises((OSError, http.client.HTTPException)):
        ask(server)
    assert server.asked == len(web.WAITS) + 1


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
