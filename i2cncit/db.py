"""SQLite storage for operators, API tokens and sessions.

The database is additive: ``bots.txt``, ``commands.json``, the peer rosters and
the file audit trail all stay exactly where they were. This holds the things
the old flat layout could not express — who an operator is, which API tokens
exist, when they expire, and which browser sessions are live.

Why SQLite: no server to run, no connection string to secure, and it works
inside the container with a mounted volume. It also gives real transactions
for the writes that must not interleave — token revoke, password change, DEK
rotation.

The file itself is **not** encrypted (SQLCipher is not a dependency). Secrets
*inside* it are encrypted under the data-encryption key, and that key is not in
the file. Together with volume-level encryption that is a reasonable posture
for a red-team controller; see SECURITY.md for the boundary.
"""

from __future__ import annotations

import logging
import secrets
import sqlite3
import threading
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .crypto import KeyManager, KeyRing

LOG = logging.getLogger("i2cncit.db")

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_info (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    version    INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS keyring (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    kek_salt         BLOB NOT NULL,
    wrapped_dek      TEXT NOT NULL,
    dek_version      INTEGER NOT NULL,
    updated_at       TEXT NOT NULL,
    -- The previous key is kept here only while a rotation is running, so an
    -- interrupted rotation is still recoverable.
    wrapped_dek_old  TEXT,
    dek_old_version  INTEGER
);

CREATE TABLE IF NOT EXISTS operators (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    totp_secret    TEXT,                 -- sealed with the DEK
    totp_confirmed INTEGER NOT NULL DEFAULT 0,
    -- The last TOTP counter accepted for this operator. Without it a code is
    -- replayable as often as its 30-second window is open.
    totp_last_step  INTEGER,
    role           TEXT NOT NULL DEFAULT 'operator',
    disabled       INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until   TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    last_login_at  TEXT
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    operator_id INTEGER NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    token_hash  TEXT NOT NULL,           -- argon2id digest, not the token
    token_lookup TEXT,                   -- sha256 hex: the indexable find key
    prefix      TEXT NOT NULL,           -- first characters, for display only
    role        TEXT NOT NULL DEFAULT 'operator',
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    last_used_at TEXT,
    revoked_at  TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,       -- opaque random id, held by the cookie
    operator_id INTEGER REFERENCES operators(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL DEFAULT 'web',
    csrf_token  TEXT NOT NULL,
    pending_totp INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    last_seen_at TEXT,
    revoked_at  TEXT,
    user_agent  TEXT,
    source      TEXT
);

CREATE INDEX IF NOT EXISTS idx_tokens_hash ON api_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_tokens_operator ON api_tokens(operator_id);
CREATE INDEX IF NOT EXISTS idx_sessions_operator ON sessions(operator_id);

-- The federated findings board shares this file: posts are immutable and
-- signed, identities are sealed with the data key, and peers are the only
-- addresses this node will ever pull from.
CREATE TABLE IF NOT EXISTS forum_posts (
    hash        TEXT PRIMARY KEY,
    author      TEXT NOT NULL,
    board       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    parent      TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    pow_nonce   TEXT NOT NULL,
    signature   TEXT NOT NULL,
    origin      TEXT NOT NULL DEFAULT 'local',
    seen_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS forum_identities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    address     TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    secret      TEXT,                       -- sealed with the DEK
    imported_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS forum_peers (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    address     TEXT NOT NULL UNIQUE,      -- .i2p destination or host:port
    label       TEXT NOT NULL DEFAULT '',
    boards      TEXT NOT NULL DEFAULT '',  -- comma-separated; empty = all
    accepted_authors TEXT NOT NULL DEFAULT '',  -- comma-separated; empty = follow list
    auto_sync   INTEGER NOT NULL DEFAULT 0,
    last_sync_at TEXT,
    last_error  TEXT,
    added_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS forum_follows (
    address     TEXT PRIMARY KEY,
    label       TEXT NOT NULL DEFAULT '',
    added_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_posts_board ON forum_posts(board, created_at);
CREATE INDEX IF NOT EXISTS idx_posts_author ON forum_posts(author);
CREATE INDEX IF NOT EXISTS idx_posts_seen ON forum_posts(seen_at);
"""

# Indexes that depend on a migrated column: these are created *after* the
# v1 -> v2 migration has added ``api_tokens.token_lookup``, never inside
# SCHEMA, where an existing v1 database would fail the executescript before
# the column exists.
POST_MIGRATION_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_tokens_lookup ON api_tokens(token_lookup)",
)


class DatabaseError(Exception):
    """The database could not be opened, migrated, or written."""


# --------------------------------------------------------------------------
# timestamps
# --------------------------------------------------------------------------


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds")


def parse_iso(text: str | None) -> datetime | None:
    if not text:
        return None
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _aware(moment: datetime) -> datetime:
    """Treat a naive datetime as UTC, so arithmetic across rows is sane."""
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------
# rows
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Operator:
    id: int
    username: str
    password_hash: str
    totp_secret: str | None
    totp_confirmed: bool
    totp_last_step: int | None
    role: str
    disabled: bool
    failed_attempts: int
    locked_until: datetime | None
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None

    @property
    def two_factor_required(self) -> bool:
        return self.totp_confirmed


@dataclass(frozen=True)
class ApiToken:
    id: int
    operator_id: int
    name: str
    prefix: str
    role: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked: bool

    @property
    def expired(self) -> bool:
        return self.expires_at is not None and utcnow() >= _aware(self.expires_at)

    @property
    def active(self) -> bool:
        return not self.revoked and not self.expired


@dataclass(frozen=True)
class Session:
    id: str
    operator_id: int | None
    kind: str
    csrf_token: str
    pending_totp: bool
    created_at: datetime
    expires_at: datetime
    last_seen_at: datetime | None
    revoked: bool
    user_agent: str | None
    source: str | None

    @property
    def expired(self) -> bool:
        return utcnow() >= _aware(self.expires_at)

    @property
    def live(self) -> bool:
        return not self.revoked and not self.expired


# --------------------------------------------------------------------------
# database
# --------------------------------------------------------------------------


class _KeyRingStore:
    """Bridges :class:`crypto.KeyManager` to the ``keyring`` table."""

    def __init__(self, db: Database):
        self._db = db

    def read(self) -> KeyRing | None:
        row = self._db.query_one(
            "SELECT kek_salt, wrapped_dek, dek_version, updated_at, "
            "wrapped_dek_old, dek_old_version FROM keyring WHERE id = ?",
            (1,),
        )
        if row is None:
            return None
        return KeyRing(
            kek_salt=bytes(row["kek_salt"]),
            wrapped_dek=row["wrapped_dek"],
            dek_version=row["dek_version"],
            updated_at=row["updated_at"],
            wrapped_dek_old=row["wrapped_dek_old"],
            dek_old_version=row["dek_old_version"],
        )

    def create(self, ring: KeyRing) -> None:
        self._db.execute(
            "INSERT INTO keyring (id, kek_salt, wrapped_dek, dek_version, "
            "updated_at, wrapped_dek_old, dek_old_version) "
            "VALUES (1, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET kek_salt = excluded.kek_salt, "
            "wrapped_dek = excluded.wrapped_dek, "
            "dek_version = excluded.dek_version, updated_at = excluded.updated_at, "
            "wrapped_dek_old = excluded.wrapped_dek_old, "
            "dek_old_version = excluded.dek_old_version",
            (
                ring.kek_salt,
                ring.wrapped_dek,
                ring.dek_version,
                ring.updated_at,
                ring.wrapped_dek_old,
                ring.dek_old_version,
            ),
        )


class Database:
    """One connection per thread, WAL mode, and a lock for writes.

    SQLite connections are not shareable across threads, and Flask serves each
    request on a different worker thread. ``threading.local`` gives each thread
    its own connection; the write serialisation is left to SQLite itself in WAL
    mode, which allows readers to proceed during a write.
    """

    def __init__(self, path: Path, *, autocommit: bool = True):
        self.path = path
        self.autocommit = autocommit
        self._local = threading.local()
        self._migrated = False
        self._migrate_lock = threading.Lock()

    # -- connections -----------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # -- schema ----------------------------------------------------------

    def migrate(self) -> None:
        """Create the schema if needed. Idempotent and safe to call on start.

        Existing databases are migrated forward in place, because an operator's
        live C2 has real tokens in this table and a rebuild is not an option:
        adding a column SQLite does not know is an ``ALTER TABLE`` here.
        """
        with self._migrate_lock:
            if self._migrated:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = self.conn
            conn.executescript(SCHEMA)
            row = conn.execute(
                "SELECT version FROM schema_info WHERE id = 1"
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO schema_info (id, version, created_at) VALUES (1, ?, ?)",
                    (SCHEMA_VERSION, iso(utcnow())),
                )
                LOG.info("Created database schema at %s", self.path)
            elif row[0] < SCHEMA_VERSION:
                self._migrate_v1_to_v2(conn)
                conn.execute(
                    "UPDATE schema_info SET version = ? WHERE id = 1",
                    (SCHEMA_VERSION,),
                )
                LOG.info("Migrated database %s to schema v%d", self.path, SCHEMA_VERSION)
            # Column-dependent indexes go last: on an existing v1 database the
            # lookup column does not exist until the migration above runs, and
            # an index statement inside SCHEMA would abort the executescript.
            for statement in POST_MIGRATION_INDEXES:
                conn.execute(statement)
            self._migrated = True

    @staticmethod
    def _migrate_v1_to_v2(conn) -> None:
        """v1 -> v2: the indexed token lookup column.

        v1 verified every non-revoked token with argon2 on every request,
        which made a request with an unknown token cost ~70 ms *per stored
        token*. v2 keeps the argon2 digest at rest and adds a deterministic
        sha256 find key, so the common case (unknown token) is an index miss
        and the rare case (right token) still pays one argon2 verify.
        """
        columns = {r[1] for r in conn.execute("PRAGMA table_info(api_tokens)")}
        if "token_lookup" not in columns:
            conn.execute("ALTER TABLE api_tokens ADD COLUMN token_lookup TEXT")
        # Rows written before the column existed have no lookup: derive it from
        # nothing (the plaintext is gone), so they simply authenticate through
        # the argon2 fallback path until reissued.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tokens_lookup ON api_tokens(token_lookup)"
        )

    @property
    def exists(self) -> bool:
        return self.path.exists() and (self.path.stat().st_size > 0)

    # -- queries ---------------------------------------------------------

    def query_all(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, tuple(params)).fetchall()

    def query_one(self, sql: str, params: Iterable[Any] = ()):
        return self.conn.execute(sql, tuple(params)).fetchone()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        """A single write, already committed (``isolation_level=None``)."""
        return self.conn.execute(sql, tuple(params))

    def transaction(self) -> _Transaction:
        return _Transaction(self.conn)

    # -- keyring ---------------------------------------------------------

    def keyring(self) -> _KeyRingStore:
        return _KeyRingStore(self)

    def key_manager(self) -> KeyManager:
        return KeyManager(self.keyring())


class _Transaction:
    """Group statements so a failure cannot leave a half-written row."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self) -> sqlite3.Connection:
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type, exc, traceback) -> bool:
        if exc_type is None:
            self.conn.execute("COMMIT")
        else:
            with suppress(sqlite3.Error):  # pragma: no cover - already rolled back
                self.conn.execute("ROLLBACK")
        return False


# --------------------------------------------------------------------------
# helpers shared by the operator layer
# --------------------------------------------------------------------------


def new_session_id() -> str:
    return secrets.token_urlsafe(32)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(24)


def row_to_operator(row: sqlite3.Row) -> Operator:
    return Operator(
        id=row["id"],
        username=row["username"],
        password_hash=row["password_hash"],
        totp_secret=row["totp_secret"],
        totp_confirmed=bool(row["totp_confirmed"]),
        totp_last_step=row["totp_last_step"],
        role=row["role"],
        disabled=bool(row["disabled"]),
        failed_attempts=row["failed_attempts"],
        locked_until=parse_iso(row["locked_until"]),
        created_at=parse_iso(row["created_at"]) or utcnow(),
        updated_at=parse_iso(row["updated_at"]) or utcnow(),
        last_login_at=parse_iso(row["last_login_at"]),
    )


def row_to_token(row: sqlite3.Row) -> ApiToken:
    return ApiToken(
        id=row["id"],
        operator_id=row["operator_id"],
        name=row["name"],
        prefix=row["prefix"],
        role=row["role"],
        created_at=parse_iso(row["created_at"]) or utcnow(),
        expires_at=parse_iso(row["expires_at"]),
        last_used_at=parse_iso(row["last_used_at"]),
        revoked=bool(row["revoked_at"]),
    )


def row_to_session(row: sqlite3.Row) -> Session:
    return Session(
        id=row["id"],
        operator_id=row["operator_id"],
        kind=row["kind"],
        csrf_token=row["csrf_token"],
        pending_totp=bool(row["pending_totp"]),
        created_at=parse_iso(row["created_at"]) or utcnow(),
        expires_at=parse_iso(row["expires_at"]) or utcnow(),
        last_seen_at=parse_iso(row["last_seen_at"]),
        revoked=bool(row["revoked_at"]),
        user_agent=row["user_agent"],
        source=row["source"],
    )


def open_database(settings) -> tuple[Database, KeyManager]:
    """Open (creating if needed) the database and its key manager."""
    path = Path(settings.db_file)
    db = Database(path)
    db.migrate()
    return db, db.key_manager()


__all__ = [
    "ApiToken",
    "Database",
    "DatabaseError",
    "Operator",
    "SCHEMA_VERSION",
    "Session",
    "iso",
    "new_csrf_token",
    "new_session_id",
    "open_database",
    "parse_iso",
    "row_to_operator",
    "row_to_session",
    "row_to_token",
    "utcnow",
]
