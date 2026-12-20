"""Safety defaults: authorization notice, timeouts, and rate limits.

kalqscan is read-only. These limits keep a scan from looking like an attack.
"""

from __future__ import annotations

import threading
import time

NOTICE = """\
kalqscan is a read-only defensive scanner.
Scan only systems you are authorized to test.
It does not exploit, brute-force, or submit credentials.
It makes no telemetry or update calls.
"""

# Conservative defaults for a bank jump host.
DEFAULT_TIMEOUT = 8.0
DEFAULT_CONCURRENCY = 4
DEFAULT_DELAY = 0.15
DEFAULT_MAX_HOSTS = 256


class RateLimiter:
    """Space outbound probes so a scan stays gentle on production networks."""

    def __init__(self, delay_seconds: float = DEFAULT_DELAY) -> None:
        self.delay_seconds = max(0.0, delay_seconds)
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.delay_seconds <= 0:
            return
        with self._lock:
            now = time.monotonic()
            sleep_for = self._next - now
            self._next = max(now, self._next) + self.delay_seconds
        if sleep_for > 0:
            time.sleep(sleep_for)
