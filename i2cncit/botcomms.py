"""Outbound calls to bots: authentication, retries, concurrency, I2P routing.

Three things matter here for an operator running a real engagement:

* **Speed.** One shared worker pool for the process, and a ``requests.Session``
  per worker so TCP connections to a bot are reused across polls and pushes.
  Previously each request built a fresh pool and fresh connections, so a
  heartbeat of 200 hosts paid 200 connection setups every time.
* **Reliability.** A single transient failure used to be indistinguishable
  from a dead bot. Calls now retry with bounded backoff and report why.
* **I2P correctness.** An I2P destination is dialled through the router's HTTP
  proxy rather than resolved locally, so ``.i2p`` bots work at all.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Any

import requests
from requests.adapters import HTTPAdapter

from .auth import auth_headers
from .validation import build_target_url, is_i2p_host, split_host_port

LOG = logging.getLogger("i2cncit.botcomms")

# One pool per worker count. Reusing the pool is what preserves thread-local
# sessions, and therefore connection reuse, between requests.
_POOLS: dict[int, ThreadPoolExecutor] = {}
_POOL_LOCK = threading.Lock()
_local = threading.local()


def worker_pool(workers: int) -> ThreadPoolExecutor:
    """The shared pool for this worker count, created on first use."""
    with _POOL_LOCK:
        pool = _POOLS.get(workers)
        if pool is None or getattr(pool, "_shutdown", False):
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="bot-ws")
            _POOLS[workers] = pool
        return pool


def close_pools() -> None:
    """Shut every worker pool. Used by tests and clean shutdown."""
    with _POOL_LOCK:
        for pool in _POOLS.values():
            pool.shutdown(wait=False, cancel_futures=True)
        _POOLS.clear()


def _session() -> requests.Session:
    """One session per worker thread, with a pool sized for reuse."""
    sess = getattr(_local, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.mount("http://", HTTPAdapter(pool_connections=8, pool_maxsize=8))
        sess.mount("https://", HTTPAdapter(pool_connections=8, pool_maxsize=8))
        _local.session = sess
    return sess


@dataclass(frozen=True)
class CallResult:
    """Outcome of one bot call."""

    ok: bool
    detail: str
    attempts: int = 1


@dataclass(frozen=True)
class _Response:
    status: int
    text: str


class BotClient:
    """Makes authenticated, scope-checked, retrying calls to bots."""

    def __init__(self, settings, scope=None, audit=None):
        self.settings = settings
        self.scope = scope
        self.audit = audit
        self._headers = auth_headers(settings.token)
        self._pool = worker_pool(settings.bot_workers)

    # -- policy ----------------------------------------------------------

    def url_for(self, entry: str, path: str) -> tuple[str | None, bool]:
        """Return ``(url, uses_i2p_proxy)`` or ``(None, False)`` if refused."""
        host, _port = split_host_port(entry.strip().strip("[]"))
        if host and self.scope is not None and self.scope.decide(host).denied:
            return None, False
        url = build_target_url(
            entry,
            path,
            allowed_ports=self.settings.allowed_ports,
            allow_private=self.settings.allow_private_targets,
        )
        if url is None:
            return None, False
        return url, is_i2p_host(host or "")

    # -- single call -----------------------------------------------------

    def _raw(
        self, entry: str, path: str, payload: dict[str, Any] | None
    ) -> tuple[bool, str, _Response | None]:
        """Policy check, then one request with retries. Never raises."""
        url, via_proxy = self.url_for(entry, path)
        if url is None:
            host, _ = split_host_port(entry.strip().strip("[]"))
            reason = (
                self.scope.decide(host).reason
                if host and self.scope
                else "invalid entry"
            )
            LOG.debug("Refusing %s to %s: %s", path, entry, reason)
            if self.audit is not None:
                self.audit.record(
                    "bot_call_refused",
                    target=entry,
                    allowed=False,
                    result="refused",
                    detail=f"{path}: {reason}",
                )
            return False, f"refused: {reason}", None

        proxies = (
            {
                "http": self.settings.i2p_http_proxy,
                "https": self.settings.i2p_http_proxy,
            }
            if via_proxy
            else None
        )
        attempts = self.settings.bot_retries + 1
        last_detail = "not attempted"
        for attempt in range(1, attempts + 1):
            try:
                response = self._request(url, path, payload, proxies)
            except requests.RequestException as exc:
                last_detail = type(exc).__name__
                if attempt < attempts:
                    time.sleep(self.settings.bot_backoff * (2 ** (attempt - 1)))
                    continue
                return False, last_detail, None
            # A definitive answer (including 4xx) stops the retry loop; only
            # 5xx and transport errors are worth another attempt.
            if response.status_code < 500:
                return (
                    response.status_code == 200,
                    f"HTTP {response.status_code}",
                    _Response(response.status_code, response.text),
                )
            last_detail = f"HTTP {response.status_code}"
            if attempt < attempts:
                time.sleep(self.settings.bot_backoff * (2 ** (attempt - 1)))
        return False, last_detail, None

    def _request(
        self,
        url: str,
        path: str,
        payload: dict[str, Any] | None,
        proxies: dict[str, str] | None,
    ) -> requests.Response:
        sess = _session()
        if payload is None:
            return sess.get(
                url,
                timeout=self.settings.http_timeout,
                headers=self._headers,
                proxies=proxies,
            )
        return sess.post(
            url,
            json=payload,
            timeout=self.settings.http_timeout,
            headers=self._headers,
            proxies=proxies,
        )

    def call(
        self, entry: str, path: str, payload: dict[str, Any] | None = None
    ) -> CallResult:
        ok, detail, _ = self._raw(entry, path, payload)
        return CallResult(ok, detail)

    # -- convenience -----------------------------------------------------

    def ping(self, entry: str) -> str | None:
        """Return ``entry`` when the bot answers ``/ping`` with ``pong``.

        Something else on the port returning 200 without ``pong`` is reported
        as down rather than counted as a live bot.
        """
        ok, _detail, response = self._raw(entry, "/ping", None)
        if not ok or response is None:
            return None
        return entry if "pong" in response.text.lower() else None

    def push(self, entry: str, cmd: str) -> CallResult:
        return self.call(entry, "/run", {"cmd": cmd})

    # -- bulk ------------------------------------------------------------

    def map(self, entries: list[str], func: Callable) -> list[Any]:
        """Run ``func`` over the roster on the shared worker pool.

        Results come back in roster order. A task that somehow outlives its
        deadline is reported as a failure instead of raising and losing the
        whole batch.
        """
        if not entries:
            return []
        futures = [self._pool.submit(func, entry) for entry in entries]
        results: list[Any] = []
        deadline = self.settings.http_timeout * (self.settings.bot_retries + 2) + 1
        for entry, future in zip(entries, futures):
            try:
                results.append(future.result(timeout=deadline))
            except FutureTimeout:
                results.append(None)
            except Exception as exc:  # one bad host must not lose the batch
                LOG.debug("Task for %s failed: %s", entry, exc)
                results.append(None)
        return results

    def scan_alive(self, entries: list[str]) -> list[str]:
        """Ping every entry concurrently; returns those that answered."""
        results = self.map(entries, self.ping)
        return [entry for entry, alive in zip(entries, results) if alive]

    def broadcast(
        self, entries: list[str], cmd: str, action: str = "broadcast"
    ) -> tuple[int, list[str]]:
        """Push a command to every entry. Returns ``(sent, failures)``."""
        results = self.map(entries, lambda entry: self.push(entry, cmd))
        failures: list[str] = []
        sent = 0
        for entry, result in zip(entries, results):
            if isinstance(result, CallResult) and result.ok:
                sent += 1
            else:
                failures.append(f"{entry} ({result.detail if result else 'timed out'})")
        return sent, failures


__all__ = [
    "BotClient",
    "CallResult",
    "close_pools",
    "worker_pool",
]
