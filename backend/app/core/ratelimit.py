"""In-process token-bucket rate limiting.

One process on Railway, so an in-memory bucket is sufficient for v1. Buckets
are keyed by route group; a multi-instance deployment would need a shared store.
"""

from __future__ import annotations

import threading
import time


class TokenBucket:
    def __init__(self, per_minute: int) -> None:
        self.capacity = float(max(per_minute, 1))
        self.rate = self.capacity / 60.0
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            return False
