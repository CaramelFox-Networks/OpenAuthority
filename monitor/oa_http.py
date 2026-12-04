#
# OpenAuthority
# Copyright (C) 2026 CaramelFox Networks LLC
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP transport for the monitor: urllib with retries.

Part of the OpenAuthority monitor (oa_monitor.py); shares no code with the service."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any


class FetchError(Exception):
    pass


class HttpTransport:
    """Small urllib wrapper with retries. Tests substitute a fake."""

    def __init__(self, timeout: float = 60, retries: int = 3, delay: float = 0.0):
        self.timeout, self.retries, self.delay = timeout, retries, delay

    def _do(self, req: urllib.request.Request) -> bytes:
        last: Exception | None = None
        for attempt in range(self.retries):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = r.read()
                if self.delay:
                    time.sleep(self.delay)
                return data
            except urllib.error.HTTPError as e:
                if 400 <= e.code < 500 and e.code != 429:
                    raise FetchError(f"{req.full_url}: HTTP {e.code}") from e
                last = e
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = e
            time.sleep(2 ** attempt)
        raise FetchError(f"{req.full_url}: {last}")

    def get(self, url: str) -> bytes:
        return self._do(urllib.request.Request(url, headers={"User-Agent": "openauthority-monitor/1"}))

    def post_json(self, url: str, body: Any) -> bytes:
        return self._do(urllib.request.Request(
            url, data=json.dumps(body).encode(), method="POST",
            headers={"User-Agent": "openauthority-monitor/1", "Content-Type": "application/json"}))
