# Project:   hyperi-agent
# File:      scripts/web.py
# Purpose:   Reads a URL for the scripts beside it, trying again after a fault that may pass
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

import http.client
import sys
import time
import urllib.error
import urllib.request

# Seconds before each new try, for when a CDN is out of connections.
WAITS = (2, 5, 15)
TIMEOUT = 120


def read(request: urllib.request.Request) -> bytes:
    """Return the body of one answer, failing on any but a 200."""
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310
        return response.read()


def retry(request: urllib.request.Request) -> bytes:
    """Return the body, asking again after a 5xx answer or a lost connection."""
    for wait in WAITS:
        try:
            return read(request)
        except (OSError, http.client.HTTPException) as error:
            if isinstance(error, urllib.error.HTTPError) and error.code < 500:
                raise
            print(f"{error}, trying again in {wait} s", file=sys.stderr)
        time.sleep(wait)
    return read(request)
