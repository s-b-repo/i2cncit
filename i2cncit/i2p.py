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

    # -- plumbing --------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = {"Referer": f"{self.base_url}/i2psnark/"}
        if self.auth:
            if self.auth[:7].lower() == "basic ":
                headers["Authorization"] = self.auth
            else:
                headers["Authorization"] = f"Basic {self.auth}"
        return headers

    def _get(self, path: str) -> requests.Response:
        return self._session.get(
            f"{self.base_url}{path}", timeout=self.timeout, headers=self._headers()
        )

    # -- health ----------------------------------------------------------

    def reachable(self) -> bool:
        try:
            return self._get("/").status_code == 200
        except requests.RequestException as exc:
            LOG.debug("Router unreachable: %s", type(exc).__name__)
            return False

    def ready(self) -> bool:
        """True when the console is up *and* the network is running."""
        try:
            response = self._get("/")
        except requests.RequestException:
            return False
        if response.status_code != 200:
            return False
        text = response.text.lower()
        if _READY_MARKER.lower() not in text:
            return False
        return not any(marker in text for marker in _NOT_READY)

    def wait_ready(self, timeout: float = 10.0) -> bool:
        """Bounded wait for a usable router. Never blocks start-up forever."""
        deadline = time.monotonic() + max(timeout, 0)
        while time.monotonic() < deadline:
            if self.ready():
                return True
            time.sleep(1.0)
        return False

    def status(self) -> dict[str, Any]:
        return {
            "reachable": self.reachable(),
            "ready": self.ready(),
            "router": self.base_url,
            "proxy": self.http_proxy,
        }

    # -- magnets ---------------------------------------------------------

    def nonce(self) -> str | None:
        """Scrape the i2psnark form for the CSRF nonce the console requires."""
        try:
            response = self._get("/i2psnark/")
        except requests.RequestException as exc:
            LOG.debug("Could not read i2psnark form: %s", type(exc).__name__)
            return None
        if response.status_code != 200:
            return None
        match = NONCE_RE.search(response.text)
        return match.group(1) if match else None

    def add_magnet(self, magnet: str) -> MagnetResult:
        """Add one magnet link, retrying once on a stale nonce."""
        if not magnet.startswith("magnet:"):
            return MagnetResult(False, "not a magnet link")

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
                return MagnetResult(False, type(exc).__name__)

            if response.status_code in (301, 302, 303):
                self._added.add(magnet)
                return MagnetResult(True, "added")

            if response.status_code == 403 and attempt == 1:
                # Classic stale/missing nonce; refresh the session and retry.
                LOG.debug("i2psnark 403, retrying with a fresh nonce")
                continue

            if response.status_code < 300:
                lowered = response.text.lower()
                if "torrent" in lowered and "error" in lowered:
                    return MagnetResult(False, "router reported an error")
                self._added.add(magnet)
                return MagnetResult(True, "added")

            return MagnetResult(False, f"HTTP {response.status_code}")

        return MagnetResult(False, "i2psnark rejected the nonce")

    def added(self) -> set[str]:
        return set(self._added)


__all__ = ["I2PRouter", "MagnetResult"]
