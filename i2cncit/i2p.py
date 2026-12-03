"""I2P router console integration.

Two things this module fixes.

**Adding a magnet used to be silently broken.** The old code POSTed
``action=Add Torrent`` to ``/i2psnark/`` with no session and no CSRF token.
Every I2P router since ~0.9.44 rejects a form POST without the ``nonce``
hidden field, so every "Added torrent" line was a lie: the router answered 403
and the magnet was never added. The router console also requires an
``Authorization`` header when the operator has protected the console. Both are
handled here, and the response is inspected rather than trusting the status
code alone.

**Readiness.** The old check was "does something answer 200 on /", which is
true while the router is still integrating and refuses tunnels. It now waits
bounded time for the console to report a running network.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from typing import Any

import requests

LOG = logging.getLogger("i2cncit.i2p")

NONCE_RE = re.compile(r'name=["\']nonce["\'][^>]*value=["\']([^"\']+)["\']')
# Markers the router console shows while it is still starting up.
_NOT_READY = ("starting", "integrating", "firewalled", "testing network")
_READY_MARKER = "I2P Router Console"
# The infohash of an added torrent, as the console lists it.
BTIH_RE = re.compile(r"urn:btih:([0-9a-fA-F]{40}|[2-7A-Z]{32})")
# Hard cap on any console page read: a router answer is kilobytes, and an
# uncompressed multi-megabyte "console" is something else entirely.
MAX_PAGE_BYTES = 2 * 1024 * 1024
# Backoff for repeated router failures: without it a dead router turns every
# sync pass into one connect-timeout per magnet, forever.
BACKOFF_START = 15.0
BACKOFF_MAX = 300.0


@dataclass(frozen=True)
class MagnetResult:
    ok: bool
    detail: str


class I2PRouter:
    """Client for the local I2P router console and its HTTP proxy."""

    def __init__(
        self,
        base_url: str,
        http_proxy: str = "http://127.0.0.1:4444",
        auth: str = "",
        timeout: float = 5.0,
        session: requests.Session | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.http_proxy = http_proxy.rstrip("/")
        self.auth = auth
        self.timeout = timeout
        self._session = session or requests.Session()
        self._added: set[str] = set()
        # Router-failure backoff state: consecutive failures and the monotonic
        # time at which the next attempt is allowed.
        self._failures = 0
        self._hold_until = 0.0

    # -- plumbing --------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = {"Referer": f"{self.base_url}/i2psnark/"}
        if self.auth:
            if self.auth[:7].lower() == "basic ":
                headers["Authorization"] = self.auth
            else:
                headers["Authorization"] = f"Basic {self.auth}"
        return headers

    def _get_text(self, path: str) -> str | None:
        """GET a console page as text, bounded by ``MAX_PAGE_BYTES``.

        ``None`` for any transport failure, a non-200, or an over-cap body:
        callers treat "no page" as "not ready", never as an exception — a dead
        router must not turn a status probe into a 500.
        """
        try:
            response = self._get(path)
        except requests.RequestException as exc:
            LOG.debug("i2p console unreachable (%s): %s", path, type(exc).__name__)
            return None
        try:
            if response.status_code != 200:
                return None
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                size += len(chunk)
                if size > MAX_PAGE_BYTES:
                    LOG.debug("i2p console page over cap: %s", path)
                    return None
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", "replace")
        finally:
            response.close()

    def _get(self, path: str) -> requests.Response:
        return self._session.get(
            f"{self.base_url}{path}",
            timeout=self.timeout,
            headers=self._headers(),
            stream=True,
        )

    # -- health ----------------------------------------------------------

    def reachable(self) -> bool:
        try:
            response = self._get("/")
            ok = response.status_code == 200
            response.close()
        except requests.RequestException as exc:
            LOG.debug("Router unreachable: %s", type(exc).__name__)
            ok = False
        self._note_result(ok)
        return ok

    # -- failure backoff -------------------------------------------------

    def _note_result(self, ok: bool) -> None:
        """Record a router interaction, growing the hold after failures."""
        if ok:
            self._failures = 0
            self._hold_until = 0.0
            return
        self._failures = min(self._failures + 1, 12)
        hold = min(BACKOFF_START * (2 ** (self._failures - 1)), BACKOFF_MAX)
        self._hold_until = time.monotonic() + hold

    def cooling_down(self) -> bool:
        """True while repeated failures have paused router work."""
        return time.monotonic() < self._hold_until

    def ready(self) -> bool:
        """True when the console is up *and* the network is running."""
        text = self._get_text("/")
        if text is None:
            return False
        lowered = text.lower()
        if _READY_MARKER.lower() not in lowered:
            return False
        return not any(marker in lowered for marker in _NOT_READY)

    def wait_ready(self, timeout: float = 10.0) -> bool:
        """Bounded wait for a usable router. Never blocks start-up forever.

        Always probes at least once, so ``wait_ready(0)`` is a single check
        rather than an unconditional ``False``.
        """
        deadline = time.monotonic() + max(timeout, 0)
        while True:
            if self.ready():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(1.0)

    def status(self) -> dict[str, Any]:
        if self.cooling_down():
            # A router that just failed is not re-probed every time someone
            # asks for status: report the hold instead of paying the timeout.
            return {
                "reachable": False,
                "ready": False,
                "cooling_down": True,
                "router": self.base_url,
                "proxy": self.http_proxy,
                "magnets_added": len(self._added),
                "failures": self._failures,
            }
        return {
            "reachable": self.reachable(),
            "ready": self.ready(),
            "cooling_down": False,
            "router": self.base_url,
            "proxy": self.http_proxy,
            "magnets_added": len(self._added),
            "failures": self._failures,
        }

    # -- magnets ---------------------------------------------------------

    def nonce(self) -> str | None:
        """Scrape the i2psnark form for the CSRF nonce the console requires."""
        try:
            text = self._get_text("/i2psnark/")
        except requests.RequestException as exc:
            LOG.debug("Could not read i2psnark form: %s", type(exc).__name__)
            return None
        if text is None:
            return None
        match = NONCE_RE.search(text)
        return match.group(1) if match else None

    def infohashes(self) -> set[str]:
        """The btih hashes the console currently lists on the i2psnark page."""
        try:
            text = self._get_text("/i2psnark/")
        except requests.RequestException:
            return set()
        return {m.lower() for m in BTIH_RE.findall(text or "")}

    @staticmethod
    def magnet_infohash(magnet: str) -> str | None:
        """The btih of a magnet link, or ``None`` when it carries none."""
        match = re.search(r"xt=urn:btih:([0-9a-fA-F]{40}|[2-7A-Z]{32})", magnet)
        return match.group(1).lower() if match else None

    def add_magnet(self, magnet: str) -> MagnetResult:
        """Add one magnet link, retrying once on a stale nonce.

        The router's answer is not trusted on its own: after the form is
        accepted, the torrent list is re-read and the magnet's infohash must
        actually appear. That is the same failure this module was written for —
        a 200/302 that never added anything — seen from the other side.
        """
        if not magnet.startswith("magnet:"):
            return MagnetResult(False, "not a magnet link")
        wanted = self.magnet_infohash(magnet)
        if wanted is None:
            # No btih means nothing can ever be matched in the torrent list,
            # so there is no way to verify the add: refuse it here instead of
            # reporting an add that cannot be checked.
            return MagnetResult(False, "magnet carries no btih infohash")

        for attempt in (1, 2):
            nonce = self.nonce()
            # The router accepts an empty nonce when CSRF is disabled, so the
            # attempt is worth making either way.
            data: dict[str, str] = {
                "action": "Add Torrent",
                "magnet": magnet,
                "tracker": "",
                "name": "",
            }
            if nonce:
                data["nonce"] = nonce

            try:
                response = self._session.post(
                    f"{self.base_url}/i2psnark/",
                    data=data,
                    timeout=self.timeout,
                    headers=self._headers(),
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                self._note_result(False)
                return MagnetResult(False, type(exc).__name__)

            accepted = response.status_code in (301, 302, 303)
            if not accepted and response.status_code < 300:
                lowered = (response.text or "").lower()
                if "torrent" in lowered and "error" in lowered:
                    self._note_result(False)
                    return MagnetResult(False, "router reported an error")
                accepted = True
            response.close()

            if not accepted:
                if response.status_code == 403 and attempt == 1:
                    # Classic stale/missing nonce; refresh the session and retry.
                    LOG.debug("i2psnark 403, retrying with a fresh nonce")
                    continue
                self._note_result(False)
                return MagnetResult(False, f"HTTP {response.status_code}")

            # Accepted on paper: confirm the torrent is really listed.
            if wanted in self.infohashes():
                self._added.add(magnet)
                self._note_result(True)
                return MagnetResult(True, "added")
            if attempt == 1:
                LOG.debug("magnet accepted but not listed yet; retrying once")
                continue
            self._note_result(False)
            return MagnetResult(
                False, "router accepted the form but the torrent is not listed"
            )

        return MagnetResult(False, "i2psnark rejected the nonce")

    def added(self) -> set[str]:
        return set(self._added)


__all__ = ["I2PRouter", "MagnetResult"]
