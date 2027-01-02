# Project:   hyperi-agent
# File:      scripts/web.py
# Purpose:   Reads a URL for the scripts beside it, trying again after a fault that may pass
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED
"""Read a URL, for the scripts beside this one."""

import http.client
import json
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable

# Seconds before each new try, for when a CDN is out of connections.
WAITS = (2, 5, 15)
# The longest wait a 429 or 403 may ask for, so that a build isn't held up.
MOST_WAIT = 120
TIMEOUT = 120


def read(request: urllib.request.Request) -> bytes:
    """Return the body of one answer, failing on any but a 200."""
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310
        return response.read()


def wait_after(error: Exception, wait: int) -> int | None:
    """Return the seconds until the next try, `wait` or what a 429 or 403 asks for.

    None where the answer won't change, or not within `MOST_WAIT`.
    """
    if not isinstance(error, urllib.error.HTTPError) or error.code >= 500:
        return wait
    told = error.headers.get("Retry-After", "").strip()
    # GitHub's rate limit is a 429, or a 403 that says when to ask again.
    is_limit = error.code == http.HTTPStatus.FORBIDDEN and told
    if error.code != http.HTTPStatus.TOO_MANY_REQUESTS and not is_limit:
        return None
    wait = max(wait, int(told)) if told.isdecimal() else wait
    return wait if wait <= MOST_WAIT else None


def retry(request: urllib.request.Request) -> bytes:
    """Return the body, asking again after a rate limit, a 5xx or a lost connection."""
    for least in WAITS:
        try:
            return read(request)
        except (OSError, http.client.HTTPException) as error:
            wait = wait_after(error, least)
            if wait is None:
                raise
            print(f"{error}, trying again in {wait} s", file=sys.stderr)
        time.sleep(wait)
    return read(request)


def tag_commit(repo: str, tag: str, get: Callable[[str], bytes]) -> str:
    """Return the commit a tag of a GitHub repo points at, which no fork can set."""
    api = f"https://api.github.com/repos/{repo}/git"
    found = json.loads(get(f"{api}/ref/tags/{tag}"))["object"]
    if found["type"] == "tag":
        found = json.loads(get(f"{api}/tags/{found['sha']}"))["object"]
    if found["type"] != "commit":
        raise ValueError(f"{tag} of {repo} names a {found['type']}, not a commit")
    return found["sha"]
