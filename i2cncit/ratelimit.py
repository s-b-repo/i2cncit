"""Bounded rolling-window rate limiting.

Keying on the client address alone lets one address exhaust the table, so the
dict is capped and the oldest entries are evicted when it overflows. Without
the cap a slow flood from many addresses grows memory without bound.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from functools import wraps

from flask import jsonify, request

LOG = logging.getLogger("i2cncit.ratelimit")


class RateLimiter:
    """Rolling-window limiter with a hard entry cap."""

    def __init__(self, limit: int, window: float, max_keys: int = 4096):
        self.limit = limit
        self.window = window
        self.max_keys = max_keys
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def _evict(self) -> None:
        if len(self._hits) <= self.max_keys:
            return
        ordered = sorted(self._hits, key=lambda k: max(self._hits[k], default=0.0))
        for key in ordered[: self.max_keys // 2]:
            del self._hits[key]

    def allow(self, bucket: str, key: str) -> bool:
        now = time.monotonic()
        cache_key = (bucket, key[:64])
        with self._lock:
            hits = [
                ts for ts in self._hits.get(cache_key, ()) if now - ts < self.window
            ]
            if len(hits) >= self.limit:
                self._hits[cache_key] = hits
                self._evict()
                return False
            hits.append(now)
            self._hits[cache_key] = hits
            self._evict()
            return True

    def reset(self) -> None:
        """Forget every tracked client (used between test cases)."""
        with self._lock:
            self._hits.clear()

    def remaining(self, bucket: str, key: str) -> int:
        """Slots left in the current window."""
        now = time.monotonic()
        cache_key = (bucket, key[:64])
        with self._lock:
            hits = [
                ts for ts in self._hits.get(cache_key, ()) if now - ts < self.window
            ]
            return max(0, self.limit - len(hits))


def rate_limited(limiter: RateLimiter, bucket: str) -> Callable:
    """Decorator that returns a JSON 429 with ``Retry-After`` when exceeded."""

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not limiter.allow(bucket, request.remote_addr or "unknown"):
                response = jsonify({"error": "rate limited"})
                response.status_code = 429
                # One full window, so a well-behaved agent waits rather than
                # hammering an already-overloaded server.
                response.headers["Retry-After"] = str(int(limiter.window))
                return response
            return view(*args, **kwargs)

        return wrapper

    return decorator


__all__ = ["RateLimiter", "rate_limited"]
