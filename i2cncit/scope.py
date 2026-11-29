"""Engagement scope enforcement.

This is the piece that turns the tool from "anything I can reach" into a
framework you can hand to a client: a scope file states which hosts are
authorised, and the server refuses to dial or register anything outside it.

The default is **fail closed**. With ``C2_SCOPE_REQUIRED=1`` (the default) and
no scope file present, outbound calls are refused rather than silently allowed:
an unscoped C2 is precisely how out-of-scope testing happens by accident.

Scope file (JSON)::

    {
      "engagement": {
        "id": "PT-2026-0042",
        "client": "Acme",
        "authorized_by": "jane@acme",
        "expires": "2026-12-31",
        "notes": "Internal perimeter test, 10.0.0.0/24 only."
      },
      "targets": ["10.0.0.5", "edge.acme.example.com", "gateway.b32.i2p"],
      "ranges": ["10.0.0.0/24", "2001:db8::/32"]
    }

``targets`` are matched exactly and may be hostnames or I2P destinations.
``ranges`` are CIDR blocks. ``engagement.expires`` is honoured when it parses
as a date.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from .validation import is_i2p_host, split_host_port

LOG = logging.getLogger("i2cncit.scope")


@dataclass(frozen=True)
class ScopeDecision:
    """Result of checking one host against the scope."""

    allowed: bool
    reason: str

    @property
    def denied(self) -> bool:
        return not self.allowed


@dataclass(frozen=True)
class Engagement:
    """The metadata half of a scope file."""

    id: str
    client: str
    authorized_by: str
    expires: date | None
    notes: str

    def expired(self, today: date | None = None) -> bool:
        if self.expires is None:
            return False
        return (today or date.today()) > self.expires


class EngagementScope:
    """Authorised targets for the current engagement.

    The file is re-read when its stat signature changes, so an engagement can
    be updated without restarting the server. A malformed file is a hard
    error: silently ignoring a broken scope file would disable the control.
    """

    def __init__(self, path: Path | None, required: bool = True) -> None:
        self.path = path
        self.required = required
        self._lock = threading.RLock()
        self._targets: set[str] = set()
        self._networks: list[ipaddress._BaseNetwork] = []
        self._engagement: Engagement | None = None
        self._error: str | None = None
        self._signature: tuple | None = None
        self.reload(force=True)

    # -- loading ---------------------------------------------------------

    @staticmethod
    def _stat_signature(path: Path | None) -> tuple | None:
        if path is None:
            return None
        try:
            st = path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    @staticmethod
    def _parse_expires(raw: Any) -> date | None:
        if not isinstance(raw, str) or not raw.strip():
            return None
        for fmt in ("%Y-%m-%d", "%Y/%m/%d"):
            try:
                return datetime.strptime(raw.strip(), fmt).date()
            except ValueError:
                continue
        LOG.warning("scope: engagement.expires %r not understood, ignoring", raw)
        return None

    def _apply(self, raw: Any) -> str | None:
        """Populate state from parsed JSON. Returns an error string or None."""
        if not isinstance(raw, dict):
            return "scope file must contain a JSON object"

        targets_raw = raw.get("targets")
        ranges_raw = raw.get("ranges")
        if not isinstance(targets_raw, list) or not isinstance(ranges_raw, list):
            return "scope file needs a 'targets' list and a 'ranges' list"

        targets: set[str] = set()
        for item in targets_raw:
            if not isinstance(item, str) or not item.strip():
                return "scope target entries must be non-empty strings"
            # Normalise to a bare host so a roster entry with a port still
            # matches a scope target written with brackets.
            host, _port = split_host_port(item.strip().rstrip("/").lower())
            host = (host or item.strip()).strip("[]").rstrip(".")
            if host:
                targets.add(host)

        networks: list[ipaddress._BaseNetwork] = []
        for item in ranges_raw:
            if not isinstance(item, str) or not item.strip():
                return "scope range entries must be non-empty strings"
            try:
                networks.append(ipaddress.ip_network(item.strip(), strict=False))
            except ValueError as exc:
                return f"invalid CIDR range {item!r}: {exc}"

        if not targets and not networks:
            return "scope file authorises nothing (no targets, no ranges)"

        engagement_raw = raw.get("engagement")
        engagement: Engagement | None = None
        if isinstance(engagement_raw, dict):
            engagement = Engagement(
                id=str(engagement_raw.get("id", "unknown")),
                client=str(engagement_raw.get("client", "unknown")),
                authorized_by=str(engagement_raw.get("authorized_by", "unknown")),
                expires=self._parse_expires(engagement_raw.get("expires")),
                notes=str(engagement_raw.get("notes", "")),
            )

        with self._lock:
            self._targets = targets
            self._networks = networks
            self._engagement = engagement
            self._error = None
        return None

    def reload(self, force: bool = False) -> str | None:
        """Re-read the scope file if it changed. Returns an error or ``None``."""
        signature = self._stat_signature(self.path)
        if not force and signature == self._signature:
            return self._error
        self._signature = signature

        if self.path is None:
            self._clear("no scope file configured")
            return self._error

        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            self._clear(f"no scope file at {self.path}")
            return self._error
        except OSError as exc:
            self._clear(f"could not read scope file: {exc}")
            return self._error

        if not text.strip():
            self._clear("scope file is empty")
            return self._error

        try:
            parsed = json.loads(text)
        except ValueError as exc:
            self._clear(f"scope file is not valid JSON: {exc}")
            return self._error

        error = self._apply(parsed)
        if error:
            self._clear(error)
        return self._error

    def _clear(self, reason: str) -> None:
        with self._lock:
            self._targets = set()
            self._networks = []
            self._engagement = None
            self._error = reason

    # -- checks ----------------------------------------------------------

    @property
    def error(self) -> str | None:
        self.reload()
        return self._error

    def loaded(self) -> bool:
        self.reload()
        return self._error is None and bool(self._targets or self._networks)

    def engagement(self) -> Engagement | None:
        self.reload()
        return self._engagement

    def _ip_allowed(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
        return any(addr in net for net in self._networks)

    def decide(self, host: str) -> ScopeDecision:
        """Is ``host`` (a bare host or ``host:port``) authorised?"""
        cleaned = host.strip().rstrip("/").lower()
        if not cleaned:
            return ScopeDecision(False, "empty target")
        # Split first, then strip brackets: "[2001:db8::1]:8080" parses as a host
        # and a port, but stripping the brackets first leaves an unparseable
        # mess and silently blackholes every IPv6 target that carries a port.
        hostname, _port = split_host_port(cleaned)
        if hostname:
            cleaned = hostname.strip("[]")

        if not self.loaded():
            if not self.required:
                return ScopeDecision(True, "scope not enforced")
            return ScopeDecision(False, self._error or "scope not loaded")

        # An engagement that ran out is no authorisation at all: the expiry used
        # to be reported by describe()/the dashboard but never enforced here, so
        # a scope file with a past 'expires' date kept unlocking every target.
        engagement = self.engagement()
        if engagement is not None and engagement.expired():
            return ScopeDecision(
                False,
                "engagement %s expired on %s"
                % (engagement.id, engagement.expires.isoformat()),
            )

        if is_i2p_host(cleaned):
            # I2P names are matched exactly: they cannot be CIDR-checked.
            return ScopeDecision(
                cleaned in self._targets,
                "i2p target in scope"
                if cleaned in self._targets
                else "i2p target out of scope",
            )

        if cleaned in self._targets:
            return ScopeDecision(True, "named target in scope")
        if self._ip_allowed(cleaned):
            return ScopeDecision(True, "address in scope range")
        return ScopeDecision(False, "target not in engagement scope")

    def is_allowed(self, host: str) -> bool:
        return self.decide(host).allowed

    def classify(self, entries: list[str]) -> tuple[list[str], list[str]]:
        """Split roster entries into ``(allowed, denied)``."""
        allowed: list[str] = []
        denied: list[str] = []
        for entry in entries:
            (allowed if self.is_allowed(entry) else denied).append(entry)
        return allowed, denied

    def describe(self) -> dict[str, Any]:
        """Status for the operator; never lists secrets."""
        engagement = self.engagement()
        return {
            "loaded": self.loaded(),
            "error": self._error,
            "enforced": self.required,
            "path": str(self.path) if self.path else None,
            "targets": sorted(self._targets),
            "ranges": sorted(str(net) for net in self._networks),
            "engagement": (
                {
                    "id": engagement.id,
                    "client": engagement.client,
                    "authorized_by": engagement.authorized_by,
                    "expires": engagement.expires.isoformat()
                    if engagement.expires
                    else None,
                    "expired": engagement.expired(),
                }
                if engagement
                else None
            ),
        }


def load_scope(settings) -> EngagementScope:
    """Build the scope object for a settings instance."""
    return EngagementScope(settings.scope_file, required=settings.scope_required)


__all__ = ["Engagement", "EngagementScope", "ScopeDecision", "load_scope"]
