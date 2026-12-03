"""Atomic file writes plus cached roster and command stores.

The hot path is an agent polling ``/getcmd`` every ``BOT_POLL_INTERVAL``
seconds. Before this module, each poll re-read and re-parsed ``commands.json``
from disk, and each sync pass re-read every peer roster. Both are now caches
keyed on ``(st_mtime_ns, st_size)``, so a steady-state poll costs one ``stat``
and a quiet sync costs one ``stat`` per file.

Writes stay atomic: temp file, then ``os.replace``. A crash mid-write cannot
truncate the roster or the command file, and concurrent writers are
serialised by a per-path lock.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Iterable, Iterator
from contextlib import suppress
from pathlib import Path
from typing import Any

from .validation import IDENTIFIER_RE

LOG = logging.getLogger("i2cncit.storage")

STORE_VERSION = 3


# --------------------------------------------------------------------------
# atomic writes
# --------------------------------------------------------------------------

_WRITE_LOCKS: dict[Path, threading.Lock] = {}
_WRITE_LOCKS_GUARD = threading.Lock()


def _write_lock_for(path: Path) -> threading.Lock:
    """One lock per target file so concurrent writers cannot interleave."""
    with _WRITE_LOCKS_GUARD:
        lock = _WRITE_LOCKS.get(path)
        if lock is None:
            lock = threading.Lock()
            _WRITE_LOCKS[path] = lock
        return lock


def atomic_write_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` atomically (temp file + fsync + ``os.replace``).

    The fsync pair is what makes the rename durable: without flushing the temp
    file *and* the directory, a power loss can leave a renamed-but-empty roster
    or command file (SQLite gets the same treatment via ``synchronous=FULL`` in
    :mod:`i2cncit.db`, so the files should not be the weak link).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with _write_lock_for(path):
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            dir_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            with suppress(OSError):
                tmp.unlink()
            raise


def atomic_write_json(path: Path, payload: Any) -> None:
    atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def read_json(path: Path, what: str) -> Any:
    """Load JSON, returning ``None`` for missing, empty or malformed files."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        LOG.warning("Could not read %s (%s): %s", what, path.name, exc)
        return None
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except ValueError as exc:
        LOG.warning("Ignoring malformed %s (%s): %s", what, path.name, exc)
        return None


def touch(path: Path, content: str) -> None:
    """Create ``path`` with ``content`` if it does not exist yet."""
    if path.exists():
        return
    try:
        atomic_write_text(path, content)
    except OSError as exc:
        LOG.error("Could not initialise %s: %s", path.name, exc)


def _stat_key(path: Path) -> tuple[int, int] | None:
    """Cheap change signature for a file, or ``None`` when it is absent."""
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def iter_lines(path: Path, max_size: int, max_line: int) -> Iterator[str]:
    """Yield sanitised lines, skipping comments, blobs and oversized files."""
    if _stat_key(path) is None:
        return
    try:
        if path.stat().st_size > max_size:
            LOG.warning("Skipping oversized roster file: %s", path.name)
            return
    except OSError:
        return
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                if len(raw) > max_line:
                    continue
                line = raw.strip()
                if line and not line.startswith("#"):
                    yield line
    except OSError as exc:
        LOG.debug("Could not read %s: %s", path.name, exc)


def _valid_entries(lines: Iterable[str]) -> set[str]:
    return {line for line in lines if IDENTIFIER_RE.match(line)}


# --------------------------------------------------------------------------
# roster
# --------------------------------------------------------------------------


class RosterStore:
    """Merged, de-duplicated roster: ``bots.txt`` plus peer shared files.

    The merged view is cached against the stat signature of every input file,
    so a sync pass that finds nothing new does no parsing and no writing.
    """

    def __init__(
        self,
        bot_file: Path,
        shared_dir: Path,
        max_entries: int = 50000,
        max_shared_file: int = 2 * 1024 * 1024,
        max_line: int = 512,
    ) -> None:
        self.bot_file = bot_file
        self.shared_dir = shared_dir
        self.max_entries = max_entries
        self.max_shared_file = max_shared_file
        self.max_line = max_line
        self._lock = threading.RLock()
        self._cache: tuple[Any, list[str]] | None = None
        # True once merged() has seen more entries than max_entries: persist()
        # then refuses to rewrite bots.txt, because writing the truncated view
        # would delete every entry past the cut.
        self.over_capacity = False

    # -- inputs ----------------------------------------------------------

    def shared_files(self) -> list[Path]:
        """Peer roster files, skipping partial, hidden and non-files."""
        try:
            entries = sorted(self.shared_dir.iterdir())
        except OSError as exc:
            LOG.debug("Could not list %s: %s", self.shared_dir.name, exc)
            return []
        files: list[Path] = []
        for entry in entries:
            try:
                if not entry.is_file():
                    continue
                if entry.name.startswith(".") or entry.suffix in {".part", ".tmp"}:
                    continue
            except OSError:
                continue
            files.append(entry)
        return files

    def _signature(self, files: list[Path]) -> tuple:
        return tuple((f.name, _stat_key(f)) for f in files)

    def local(self) -> set[str]:
        return _valid_entries(
            iter_lines(self.bot_file, self.max_shared_file, self.max_line)
        )

    # -- reads -----------------------------------------------------------

    def merged(self) -> list[str]:
        """Local + peer rosters, de-duplicated, sorted, cached."""
        files = self.shared_files()
        signature = self._signature(files)
        with self._lock:
            if self._cache is not None and self._cache[0] == signature:
                return self._cache[1]

        bots = self.local()
        for path in files:
            bots.update(
                _valid_entries(iter_lines(path, self.max_shared_file, self.max_line))
            )
        if len(bots) > self.max_entries:
            # Never silently drop bots: a truncated view that is later persisted
            # rewrites bots.txt to an arbitrary alphabetically-first subset,
            # deleting real registrations. The cap still bounds the *view*, and
            # the operator is told loudly that the roster is over it.
            LOG.error(
                "Roster over C2_MAX_BOTS: %d entries, showing %d — raise "
                "C2_MAX_BOTS or trim the shared rosters; the file will NOT be "
                "rewritten with a truncated list.",
                len(bots),
                self.max_entries,
            )
            self.over_capacity = True
        else:
            self.over_capacity = False
        result = sorted(bots)[: self.max_entries]

        with self._lock:
            self._cache = (signature, result)
        return result

    def count(self) -> int:
        return len(self.merged())

    def reload(self) -> None:
        """Drop the cache so the next read re-examines every input file.

        The sync loop calls this once per pass; between passes the merged view
        is served from the stat-signature cache.
        """
        with self._lock:
            self._cache = None

    # -- writes ----------------------------------------------------------

    def persist(self, bots: Iterable[str]) -> bool:
        """Write the merged roster. ``True`` when the file actually changed.

        Refuses while the roster is over ``max_entries``: the only caller that
        could truncate is the sync loop handing over ``merged()``, and writing
        that view back would delete every bot past the cap from bots.txt.
        """
        if self.over_capacity:
            LOG.error(
                "Refusing to persist a truncated roster to %s (over "
                "C2_MAX_BOTS); raising C2_MAX_BOTS is the fix.",
                self.bot_file.name,
            )
            return False
        cleaned = sorted(_valid_entries(bots))
        with self._lock:
            if cleaned == sorted(self.local()):
                return False
            try:
                atomic_write_text(self.bot_file, "".join(f"{b}\n" for b in cleaned))
            except OSError as exc:
                LOG.error("Could not write %s: %s", self.bot_file.name, exc)
                return False
            self._cache = None
            return True

    def register(self, bot_id: str, addr: str | None = None) -> None:
        """Add a self-registered bot identifier (and optionally its address).

        ``persist`` takes the per-path write lock itself, so this must not
        hold it: ``_write_lock_for`` hands out a non-reentrant ``Lock``.
        """
        entries = {bot_id}
        if addr:
            entries.add(addr)
        with self._lock:
            current = self.local()
            universe = current | entries
            if universe == current:
                return
            self.persist(sorted(universe))


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------


class CommandStore:
    """Queued commands, cached against the file's stat signature.

    The format is versioned. ``{"commands": {...}, "seq": {...}}`` where ``seq``
    counts how many times a command has been queued for a key; an agent
    receives ``<owner>:<seq>`` and runs the command only when that changes, so
    re-queueing an identical command runs it again instead of being swallowed.

    The legacy flat ``{"botid": "cmd"}`` mapping is migrated on first read.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._cache: tuple[Any, dict[str, Any]] | None = None

    def _default(self) -> dict[str, Any]:
        return {"version": STORE_VERSION, "commands": {}, "seq": {}}

    def _parse(self) -> dict[str, Any]:
        raw = read_json(self.path, "command store")
        if not isinstance(raw, dict):
            return self._default()
        commands = raw.get("commands")
        seq = raw.get("seq")
        if not isinstance(commands, dict) or not isinstance(seq, dict):
            # Legacy flat file (or garbage): treat keys as botid -> command.
            commands = {k: v for k, v in raw.items() if isinstance(v, str)}
            seq = {}
        clean_commands = {
            str(k): str(v) for k, v in commands.items() if isinstance(v, str)
        }
        clean_seq = {
            str(k): int(v)
            for k, v in seq.items()
            if isinstance(v, int) and not isinstance(v, bool)
        }
        return {"version": STORE_VERSION, "commands": clean_commands, "seq": clean_seq}

    def _read(self) -> dict[str, Any]:
        key = _stat_key(self.path)
        with self._lock:
            if self._cache is not None and self._cache[0] == key:
                return self._cache[1]
        data = self._parse()
        with self._lock:
            self._cache = (key, data)
        return data

    def _write(self, data: dict[str, Any]) -> None:
        atomic_write_json(self.path, data)
        with self._lock:
            self._cache = None

    # -- operations ------------------------------------------------------

    def set(self, target: str, cmd: str) -> int:
        """Queue ``cmd`` for ``target`` (botid or ``BROADCAST_KEY``)."""
        with self._lock:
            store = self._read()
            store["commands"][target] = cmd
            store["seq"][target] = int(store["seq"].get(target, 0)) + 1
            self._write(store)
            return store["seq"][target]

    def clear(self, target: str) -> bool:
        """Drop a queued command. ``True`` when something was removed."""
        with self._lock:
            store = self._read()
            if store["commands"].pop(target, None) is None:
                return False
            self._write(store)
            return True

    def lookup(self, bot_id: str, broadcast_key: str) -> tuple[str, str, int]:
        """Return ``(cmd, owner, seq)``, honouring the broadcast fallback."""
        with self._lock:
            store = self._read()
        for key in (bot_id, broadcast_key):
            if key in store["commands"]:
                return store["commands"][key], key, int(store["seq"].get(key, 0))
        return "", "", 0

    def queued(self, broadcast_key: str) -> dict[str, Any]:
        with self._lock:
            store = self._read()
        return {
            "pending_bots": sorted(store["commands"]),
            "broadcast": broadcast_key in store["commands"],
            "total": len(store["commands"]),
        }


__all__ = [
    "STORE_VERSION",
    "CommandStore",
    "RosterStore",
    "atomic_write_json",
    "atomic_write_text",
    "read_json",
    "touch",
]
