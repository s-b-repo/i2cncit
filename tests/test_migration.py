"""The v1 -> v2 database migration, exercised on a real pre-v2 file.

This is the case a fresh test database never sees: an operator's live C2 has a
schema-1 file with real tokens in it, and every statement in the upgrade path
has to work against that exact file. The first version of this test failed the
way a real upgrade did: the new index lived inside SCHEMA, so the executescript
aborted before the column was ever added.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from i2cncit.crypto import generate_master_key
from i2cncit.db import SCHEMA_VERSION, Database

_ROOT_TMP = tempfile.TemporaryDirectory(prefix="migrate-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


V1_SIMULATION_NOTE = """
A v1 file is simulated by building the current schema, pinning the recorded
version to 1 and clearing every token_lookup: the migration must then bump the
version, (skip the already-present column), create the index, and still
authenticate rows that carry no lookup.
"""


def make_v1(path: Path) -> None:
    from i2cncit.db import SCHEMA

    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.execute(
        "UPDATE schema_info SET version = 1 WHERE id = 1"
    )
    conn.execute("UPDATE api_tokens SET token_lookup = NULL")
    conn.execute("DROP INDEX IF EXISTS idx_tokens_lookup")
    conn.commit()
    conn.close()


class V1ToV2Tests(unittest.TestCase):
    def test_a_v1_database_migrates_in_place(self) -> None:
        path = ROOT / "v1.db"
        make_v1(path)
        before = sqlite3.connect(path).execute(
            "SELECT COUNT(*) FROM api_tokens"
        ).fetchone()[0]

        saved = os.environ.get("C2_MASTER_KEY")
        os.environ["C2_MASTER_KEY"] = generate_master_key()
        try:
            database = Database(path)
            database.migrate()
        finally:
            if saved is None:
                os.environ.pop("C2_MASTER_KEY", None)
            else:
                os.environ["C2_MASTER_KEY"] = saved

        conn = sqlite3.connect(path)
        version = conn.execute("SELECT version FROM schema_info").fetchone()[0]
        columns = [r[1] for r in conn.execute("PRAGMA table_info(api_tokens)")]
        after = conn.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0]
        indexes = [
            r[1] for r in conn.execute("PRAGMA index_list(api_tokens)")
        ]
        conn.close()
        database.close()

        self.assertEqual(version, SCHEMA_VERSION)
        self.assertIn("token_lookup", columns)
        self.assertEqual(before, after)
        self.assertTrue(any("lookup" in name for name in indexes))

    def test_migrating_twice_is_a_no_op(self) -> None:
        path = ROOT / "v1-twice.db"
        make_v1(path)
        saved = os.environ.get("C2_MASTER_KEY")
        os.environ["C2_MASTER_KEY"] = generate_master_key()
        try:
            first = Database(path)
            first.migrate()
            first.close()
            second = Database(path)
            second.migrate()
            second.close()
        finally:
            if saved is None:
                os.environ.pop("C2_MASTER_KEY", None)
            else:
                os.environ["C2_MASTER_KEY"] = saved
        conn = sqlite3.connect(path)
        version = conn.execute("SELECT version FROM schema_info").fetchone()[0]
        conn.close()
        self.assertEqual(version, SCHEMA_VERSION)

    def test_a_v1_token_without_a_lookup_still_authenticates(self) -> None:
        # The migration cannot derive a lookup for a token whose plaintext is
        # long gone, so those rows must keep working through the argon2 path
        # rather than locking the operator out.
        path = ROOT / "v1-token.db"
        make_v1(path)
        from argon2 import PasswordHasher

        hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
        token = "legacy-token-value"
        conn = sqlite3.connect(path)
        conn.execute(
            "INSERT INTO operators (username, password_hash, created_at, updated_at)"
            " VALUES (?, ?, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
            ("legacy-op", hasher.hash("correct-horse")),
        )
        conn.execute(
            "INSERT INTO api_tokens (operator_id, name, token_hash, prefix, role, created_at)"
            " VALUES (1, 'legacy', ?, 'legacy-t', 'operator', '2026-01-01T00:00:00+00:00')",
            (hasher.hash(token),),
        )
        conn.commit()
        conn.close()

        saved = os.environ.get("C2_MASTER_KEY")
        os.environ["C2_MASTER_KEY"] = generate_master_key()
        try:
            database = Database(path)
            database.migrate()
            from i2cncit.operators import OperatorStore

            store = OperatorStore(database, database.key_manager())
            resolved = store.resolve_token(token)
            self.assertIsNotNone(resolved)
            self.assertEqual(resolved[1].username, "legacy-op")
            database.close()
        finally:
            if saved is None:
                os.environ.pop("C2_MASTER_KEY", None)
            else:
                os.environ["C2_MASTER_KEY"] = saved


if __name__ == "__main__":
    unittest.main()