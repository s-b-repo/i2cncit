"""Append-only operator audit log.

Every state-changing and command-dispatching action is recorded as one JSON
line. The log is the artefact you hand back to a client after an engagement and
the first thing an incident responder asks for, so it records *who* (a stable
handle for the token, never the token), *what*, *against which target*, and
*whether scope allowed it*.

Records are flushed on write. ``C2_AUDIT_FSYNC=1`` additionally fsyncs, which
survives a power loss but costs throughput; it is off by default because the
default deployment does not have a compliance requirement demanding it.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

LOG = logging.getLogger("i2cncit.audit")


class AuditLog:
    """JSON-lines audit trail, safe to call from request threads."""

    def __init__(
        self, path: Path | None, operator: str = "unknown", fsync: bool = False
    ):
        self.path = path
        self.operator = operator
        self.fsync = fsync
        self._lock = threading.Lock()
        self._count = 0

    @property
    def enabled(self) -> bool:
        return self.path is not None

    def record(
        self,
        action: str,
        *,
        actor: str | None = None,
        target: str | None = None,
        allowed: bool | None = None,
        result: str | None = None,
        detail: str | None = None,
        **fields: Any,
    ) -> dict[str, Any] | None:
        """Append one record. Returns the record, or ``None`` when disabled."""
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "action": action,
            "operator": actor or self.operator,
        }
        if target is not None:
            entry["target"] = target
        if allowed is not None:
            entry["scope_allowed"] = allowed
        if result is not None:
            entry["result"] = result
        if detail is not None:
            entry["detail"] = detail
        if fields:
            entry.update(fields)

        line = json.dumps(entry, sort_keys=True)
        if not self.enabled:
            LOG.debug("audit (disabled): %s", line)
            return entry

        try:
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                    handle.flush()
                    if self.fsync:
                        os.fsync(handle.fileno())
                self._count += 1
        except OSError as exc:
            # A failed audit write must not take the server down, but it must
            # be loud: silently losing the trail is worse than the error.
            LOG.error("Could not append audit record: %s", exc)
            return None
        return entry

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        """Last ``limit`` records, newest last. For the operator CLI."""
        if not self.enabled:
            return []
        try:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        records: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        return records

    def rotate(self, keep_bytes: int = 5_000_000) -> bool:
        """Truncate an oversized log in place, keeping the most recent bytes.

        Called from the sync loop; a long-running engagement used to grow the
        audit file without bound.
        """
        if not self.enabled:
            return False
        try:
            if self.path.stat().st_size <= keep_bytes:
                return False
        except OSError:
            return False
        try:
            with self._lock:
                data = self.path.read_text(encoding="utf-8", errors="replace")
                trimmed = data[-keep_bytes:]
                trimmed = trimmed[trimmed.find("\n") + 1 :]
                atomic_append_replace(self.path, trimmed)
            LOG.warning("Rotated audit log at %s bytes", keep_bytes)
            return True
        except OSError as exc:
            LOG.error("Could not rotate audit log: %s", exc)
            return False


def atomic_append_replace(path: Path, text: str) -> None:
    from .storage import atomic_write_text

    atomic_write_text(path, text)


__all__ = ["AuditLog"]
