"""Storage and federation for the findings board.

Two rules shape this module.

**Peers are explicit.** A node syncs with the `.i2p` destinations an operator
added by hand. There is no discovery, no auto-peering and no trust for an
unknown address: without a peer entry, a caller can read nothing and write
nothing. This is what keeps a federated findings board from becoming an open
relay.

**Nothing is trusted to be honest.** Every incoming post is signature-checked
and proof-of-work-checked locally before it is stored, by the same code path a
locally authored post goes through. A peer can only ever send you a post that
verifies, which is why it is safe to serve your own board to a peer you follow.

Peers can additionally be *write-restricted*: the default is that you only
accept posts from identities you follow, and ``accepted_authors`` on a peer
records which identities are allowed in. An open "post to any author" mode
exists for interoperability but is not the default, because it means accepting
unsigned junk from anyone who can reach the port.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Iterable

from . import forum as forum_mod
from .errors import I2cncitError
from .validation import HOST_RE, split_host_port

LOG = logging.getLogger("i2cncit.forum_store")

FORUM_SCHEMA = """
CREATE TABLE IF NOT EXISTS forum_identities (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    address     TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    secret      TEXT,                       -- sealed with the DEK
    imported_at TEXT NOT NULL
);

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

CREATE INDEX IF NOT EXISTS idx_posts_board ON forum_posts(board, created_at);
CREATE INDEX IF NOT EXISTS idx_posts_author ON forum_posts(author);
CREATE INDEX IF NOT EXISTS idx_posts_seen ON forum_posts(seen_at);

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
"""


class ForumStoreError(I2cncitError):
    """The board store rejected an operation."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _unseal_or_error(blob: str | None, keys) -> str:
    if not blob:
        raise ForumStoreError("that identity is not stored locally")
    try:
        return keys.unseal(blob)
    except Exception as exc:  # CryptoError, or no key configured
        raise ForumStoreError(f"could not decrypt the identity: {exc}") from exc


class ForumStore:
    """Posts, identities, peers and follows, on one SQLite database."""

    def __init__(self, database, keys):
        self.db = database
        self.keys = keys
        # executescript() commits any transaction it is given, so it must run
        # outside an explicit BEGIN or the following COMMIT fails.
        self.db.conn.executescript(FORUM_SCHEMA)

    # -- identities ------------------------------------------------------

    def list_identities(self) -> list[dict]:
        rows = self.db.query_all(
            "SELECT address, label, imported_at, secret FROM forum_identities "
            "ORDER BY imported_at"
        )
        return [
            {
                "address": row["address"],
                "label": row["label"],
                "imported_at": row["imported_at"],
                "local": bool(row["secret"]),
            }
            for row in rows
        ]

    def add_identity(self, address: str, label: str = "", secret_b64: str = "") -> None:
        if not forum_mod.validate_address(address):
            raise ForumStoreError(f"{address!r} is not a valid ed25519 address")
        sealed = None
        if secret_b64:
            # The secret is only readable through the data key, so a stolen
            # database file does not yield a usable identity.
            sealed = self.keys.seal(secret_b64) if self.keys is not None else None
            forum_mod.load_private_key(secret_b64)  # validates the material
        try:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO forum_identities (address, label, secret, imported_at)"
                    " VALUES (?, ?, ?, ?)",
                    (address, label, sealed, _now()),
                )
        except Exception as exc:  # UNIQUE constraint surfaces here
            raise ForumStoreError(f"identity {address[:12]}… already known") from exc

    def create_identity(self, label: str = "") -> dict[str, str]:
        """Generate a local identity and store its sealed secret."""
        address, secret = forum_mod.generate_identity()
        self.add_identity(address, label, secret)
        return {"address": address, "secret": secret}

    def local_secret(self, address: str) -> str:
        row = self.db.query_one(
            "SELECT secret FROM forum_identities WHERE address = ?", (address,)
        )
        if row is None:
            raise ForumStoreError("unknown identity")
        return _unseal_or_error(row["secret"], self.keys)

    # -- posts -----------------------------------------------------------

    def has_post(self, post_hash: str) -> bool:
        return (
            self.db.query_one("SELECT 1 FROM forum_posts WHERE hash = ?", (post_hash,))
            is not None
        )

    def store_post(self, post: forum_mod.Post, origin: str) -> bool:
        """Store a verified post. ``False`` when it is already present."""
        if self.has_post(post.hash):
            return False
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO forum_posts (hash, author, board, kind, "
                "parent, body, created_at, pow_nonce, signature, origin, seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    post.hash,
                    post.author,
                    post.board,
                    post.kind,
                    post.parent,
                    post.body,
                    post.created_at,
                    post.pow_nonce,
                    post.signature,
                    origin,
                    _now(),
                ),
            )
        return True

    def author_post(
        self,
        body: str,
        address: str,
        *,
        board: str,
        kind: str = "note",
        parent: str = "",
        difficulty: int = forum_mod.DEFAULT_DIFFICULTY,
    ) -> forum_mod.Post:
        secret = self.local_secret(address)
        post = forum_mod.build_post(
            body,
            secret,
            board=board,
            kind=kind,
            parent=parent,
            difficulty=difficulty,
        )
        self.store_post(post, "local")
        return post

    def board_posts(
        self, board: str, limit: int = 200, since_hash: str = ""
    ) -> list[dict]:
        """Posts on a board, oldest first, skipping ones a caller already has."""
        rows = self.db.query_all(
            "SELECT * FROM forum_posts WHERE board = ? ORDER BY created_at, hash",
            (board,),
        )
        posts = [dict(row) for row in rows]
        if since_hash:
            start = next(
                (i for i, p in enumerate(posts) if p["hash"] == since_hash), -1
            )
            posts = posts[start + 1 :] if start >= 0 else posts
        return posts[: max(1, min(limit, 1000))]

    def boards(self) -> list[str]:
        return sorted(
            row["board"]
            for row in self.db.query_all("SELECT DISTINCT board FROM forum_posts")
        )

    def count_posts(self, board: str | None = None) -> int:
        if board:
            row = self.db.query_one(
                "SELECT COUNT(*) AS n FROM forum_posts WHERE board = ?", (board,)
            )
        else:
            row = self.db.query_one("SELECT COUNT(*) AS n FROM forum_posts")
        return int(row["n"]) if row else 0

    def authors(self) -> list[str]:
        return sorted(
            row["author"]
            for row in self.db.query_all("SELECT DISTINCT author FROM forum_posts")
        )

    # -- follows ---------------------------------------------------------

    def follows(self) -> list[str]:
        return [
            row["address"]
            for row in self.db.query_all(
                "SELECT address FROM forum_follows ORDER BY added_at"
            )
        ]

    def add_follow(self, address: str, label: str = "") -> None:
        if not forum_mod.validate_address(address):
            raise ForumStoreError("follow target must be an ed25519 address")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO forum_follows (address, label, added_at) "
                "VALUES (?, ?, ?)",
                (address, label, _now()),
            )

    def remove_follow(self, address: str) -> bool:
        cursor = self.db.execute(
            "DELETE FROM forum_follows WHERE address = ?", (address,)
        )
        return cursor.rowcount > 0

    # -- peers -----------------------------------------------------------

    def peers(self) -> list[dict]:
        rows = self.db.query_all("SELECT * FROM forum_peers ORDER BY added_at")
        return [dict(row) for row in rows]

    def get_peer(self, address: str) -> dict | None:
        row = self.db.query_one(
            "SELECT * FROM forum_peers WHERE address = ?", (address,)
        )
        return dict(row) if row else None

    def add_peer(
        self,
        address: str,
        label: str = "",
        boards: str = "",
        accepted_authors: str = "",
        auto_sync: bool = False,
    ) -> None:
        cleaned = (address or "").strip().lower()
        if not cleaned or len(cleaned) > 253:
            raise ForumStoreError("a peer address is required")
        if any(ch in cleaned for ch in " @/\n"):
            # No URLs, no userinfo, no paths, no newlines: whatever is stored
            # here is later pasted straight into a request.
            raise ForumStoreError(
                "peer address must be a bare host[:port] or a .i2p destination"
            )
        host, _port = split_host_port(cleaned)
        if not host:
            raise ForumStoreError("peer address has no host")
        if host.endswith((".i2p", ".b32.i2p")):
            # An I2P destination is resolved inside I2P, so a port on it is
            # meaningless and would be dialled on the clearnet.
            if cleaned != host:
                raise ForumStoreError("an I2P destination carries no port")
        elif not HOST_RE.match(host):
            raise ForumStoreError("peer must be a host[:port] or a .i2p destination")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO forum_peers (address, label, boards, accepted_authors,"
                " auto_sync, added_at) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(address) DO UPDATE SET label = excluded.label,"
                " boards = excluded.boards,"
                " accepted_authors = excluded.accepted_authors,"
                " auto_sync = excluded.auto_sync",
                (
                    cleaned,
                    label,
                    boards,
                    accepted_authors,
                    1 if auto_sync else 0,
                    _now(),
                ),
            )

    def remove_peer(self, address: str) -> bool:
        cursor = self.db.execute(
            "DELETE FROM forum_peers WHERE address = ?", (address,)
        )
        return cursor.rowcount > 0

    def record_sync(self, address: str, error: str = "") -> None:
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE forum_peers SET last_sync_at = ?, last_error = ? "
                "WHERE address = ?",
                (_now(), error, address),
            )

    # -- federation ------------------------------------------------------

    def peer_url(self, peer: dict, path: str) -> str:
        """Build the URL for a peer, routing I2P destinations via the proxy."""
        address = peer["address"]
        if address.lower().endswith((".i2p", ".b32")):
            return f"http://{address}{path}"
        _host, _sep, port = address.rpartition(":")
        return (
            f"http://{address}{path}"
            if port.isdigit()
            else f"http://{address}:8080{path}"
        )

    def ingest(
        self, incoming: Iterable[dict], *, peer: dict, difficulty: int
    ) -> dict[str, Any]:
        """Validate and store posts from one peer.

        Two gates, both here so they hold whatever the caller does:

        * the peer must be one that was added. An address that is not in the
          peer table is not a peer, however much it says so;
        * only posts the peer is *authorised to send* are accepted — boards it
          serves, and authors either on the follow list or explicitly listed
          for that peer.

        Everything else is counted and refused, which is why a rogue peer
        cannot push junk into a board you follow.
        """
        registered = self.get_peer(str(peer.get("address", "")))
        if registered is None:
            return {
                "accepted": [],
                "refused": [{"reason": "peer is not registered"} for _ in incoming],
            }
        peer = registered
        accepted: list[dict] = []
        refused: list[dict] = []
        allowed_boards = {
            b.strip() for b in (peer.get("boards") or "").split(",") if b.strip()
        }
        allowed_authors = {
            a.strip()
            for a in (peer.get("accepted_authors") or "").split(",")
            if a.strip()
        }
        follows = set(self.follows())

        for payload in incoming:
            if not isinstance(payload, dict):
                refused.append({"reason": "not an object"})
                continue
            board = payload.get("board", "")
            author = payload.get("author", "")
            if allowed_boards and board not in allowed_boards:
                refused.append({"reason": "board not served by this peer"})
                continue
            # Accepted authors default to the follow list: a peer you do not
            # trust for that identity gets nothing.
            if allowed_authors:
                if author not in allowed_authors:
                    refused.append({"reason": "author not accepted from this peer"})
                    continue
            elif author not in follows:
                refused.append({"reason": "author not followed"})
                continue

            ok, reason, post = forum_mod.accept_post(payload, difficulty)
            if not ok or post is None:
                refused.append({"reason": reason})
                continue
            if self.store_post(post, origin=peer["address"]):
                accepted.append(post.as_dict)
            else:
                refused.append({"reason": "already known"})
        return {"accepted": accepted, "refused": refused}


__all__ = ["FORUM_SCHEMA", "ForumStore", "ForumStoreError"]
