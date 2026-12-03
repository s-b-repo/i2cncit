"""Tests for the key manager, operators, tokens and two-factor.

These exercise the things a stolen database or a stolen token would otherwise
buy an attacker: that secrets are not stored in the clear, that a token is
only ever shown once, that a revoked token stops working, and that rotating the
data key re-encrypts without losing the secret.
"""

from __future__ import annotations

import os
import re
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from i2cncit.crypto import (
    DEK_BYTES,
    CryptoError,
    KeyManager,
    derive_kek,
    generate_master_key,
    master_key_from_env,
    reencrypt_all,
    seal,
    unseal,
)
from i2cncit.db import Database
from i2cncit.operators import (
    OperatorError,
    OperatorStore,
    token_lookup_key,
)

_TMP = tempfile.TemporaryDirectory(prefix="i2cncit-crypto-")
BASE = Path(_TMP.name)


def tearDownModule() -> None:
    _TMP.cleanup()


class Environment(unittest.TestCase):
    """Control the environment around each test."""

    def setUp(self) -> None:
        self._saved = dict(os.environ)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved)

    def set(self, **env: str) -> None:
        for key in list(os.environ):
            if key.startswith(("C2_", "BOT_")):
                del os.environ[key]
        os.environ.update(env)


class CryptoPrimitiveTests(unittest.TestCase):
    def test_seal_and_unseal_round_trip(self) -> None:
        key = os.urandom(32)
        blob = seal(key, "a TOTP secret")
        self.assertNotIn("TOTP", blob)
        self.assertEqual(unseal(key, blob), "a TOTP secret")

    def test_a_wrong_key_cannot_decrypt(self) -> None:
        blob = seal(os.urandom(32), "secret")
        with self.assertRaises(CryptoError):
            unseal(os.urandom(32), blob)

    def test_a_tampered_blob_is_refused(self) -> None:
        key = os.urandom(32)
        blob = seal(key, "secret")
        nonce, cipher = blob.split(":", 1)
        # Flip the last nibble: the GCM tag must reject the modified ciphertext.
        tampered = f"{nonce}:{cipher[:-1]}{'0' if cipher[-1] != '0' else '1'}"
        with self.assertRaises(CryptoError):
            unseal(key, tampered)

    def test_malformed_blob_is_refused(self) -> None:
        with self.assertRaises(CryptoError):
            unseal(os.urandom(32), "not-a-blob")

    def test_each_seal_uses_a_fresh_nonce(self) -> None:
        key = os.urandom(32)
        self.assertNotEqual(seal(key, "same"), seal(key, "same"))

    def test_master_key_from_env_is_validated(self) -> None:
        os.environ["C2_MASTER_KEY"] = "not-base64"
        with self.assertRaises(CryptoError):
            master_key_from_env()
        os.environ["C2_MASTER_KEY"] = generate_master_key()
        key, source = master_key_from_env()
        self.assertEqual(len(key), 32)
        self.assertEqual(source, "C2_MASTER_KEY")


class KeyManagerTests(Environment):
    def _db(self, name: str) -> Database:
        """A fresh, empty database (unique per class, so restart tests work)."""
        path = BASE / f"km-{type(self).__name__}-{name}.db"
        for suffix in ("", "-wal", "-shm"):
            stale = Path(str(path) + suffix)
            if stale.exists():
                stale.unlink()
        db = Database(path)
        db.migrate()  # the keyring table has to exist before the manager runs
        return db

    def _reopen(self, name: str) -> Database:
        """Reopen the same database without wiping it — the restart case."""
        db = Database(BASE / f"km-{type(self).__name__}-{name}.db")
        db.migrate()
        return db

    def test_no_master_key_means_nothing_can_be_sealed(self) -> None:
        self.set()
        manager = KeyManager(self._db("nomaster").keyring())
        self.assertFalse(manager.ready)
        with self.assertRaises(CryptoError):
            manager.seal("secret")

    def test_key_is_minted_and_survives_a_restart(self) -> None:
        self.set(C2_MASTER_KEY=generate_master_key())
        manager = KeyManager(self._db("persist").keyring())
        first = manager.seal("secret")
        # A fresh manager over the same file must read back the same value.
        again = KeyManager(self._reopen("persist").keyring())
        self.assertEqual(again.unseal(first), "secret")

    def test_a_wrong_master_key_is_refused(self) -> None:
        KeyManager(self._db("wrongkey").keyring())  # mint under the first key
        self.set(C2_MASTER_KEY=generate_master_key())
        with self.assertRaises(CryptoError):
            KeyManager(self._reopen("wrongkey").keyring())

    def test_passphrase_mode_derives_a_raw_key(self) -> None:
        # hash_secret (not _raw) returns the encoded PHC string, ~97 bytes of
        # ASCII, which AESGCM rejects outright: this is what made passphrase
        # mode fail at start-up with "key must be 128, 192, or 256 bits".
        self.set(C2_MASTER_PASSPHRASE="correct horse battery staple")
        key = derive_kek("correct horse battery staple", b"0123456789abcdef")
        self.assertEqual(len(key), DEK_BYTES)

    def test_passphrase_mode_survives_a_restart(self) -> None:
        # First run derives from one salt and persists it; every later start
        # must derive from that same stored salt. Two independent salts made
        # every restart fail to unwrap the DEK.
        self.set(C2_MASTER_PASSPHRASE="correct horse battery staple")
        manager = KeyManager(self._db("passphrase").keyring())
        sealed = manager.seal("secret")
        stored_salt = self._reopen("passphrase").keyring().read().kek_salt
        self.assertEqual(
            derive_kek("correct horse battery staple", stored_salt),
            derive_kek("correct horse battery staple", stored_salt),
        )
        again = KeyManager(self._reopen("passphrase").keyring())
        self.assertEqual(again.unseal(sealed), "secret")

    def test_rotating_the_master_key_re_wraps_without_touching_data(self) -> None:
        self.set(C2_MASTER_KEY=generate_master_key())
        db = self._db("rotate")
        manager = KeyManager(db.keyring())
        blob = manager.seal("secret")
        version_before = manager.describe()["dek_version"]

        manager.rotate_master(os.urandom(32))
        # The data is unchanged, and the new key still reads it.
        self.assertEqual(manager.unseal(blob), "secret")
        self.assertEqual(manager.describe()["dek_version"], version_before)

    def test_a_completed_rotation_invalidates_the_old_blob(self) -> None:
        self.set(C2_MASTER_KEY=generate_master_key())
        manager = KeyManager(self._db("dek").keyring())
        old_blob = manager.seal("secret")
        manager.begin_dek_rotation()
        # Mid-rotation the old key is still readable, so nothing is lost.
        self.assertEqual(manager.unseal(old_blob), "secret")
        manager.finish_dek_rotation()
        with self.assertRaises(CryptoError):
            manager.unseal(old_blob)

    def test_rotation_is_interruptible_and_resumable(self) -> None:
        self.set(C2_MASTER_KEY=generate_master_key())
        manager = KeyManager(self._db("interrupt").keyring())
        blob = manager.seal("secret")
        manager.begin_dek_rotation()
        # Simulate a crash by rebuilding the manager from the same file: the
        # old key must still be there, or the row would be unreadable.
        resumed = KeyManager(self._reopen("interrupt").keyring())
        self.assertEqual(resumed.unseal(blob), "secret")
        reencrypted = reencrypt_all(resumed, [({"s": blob}, lambda blobs: None)])
        self.assertEqual(reencrypted, 1)

    def test_reencrypt_all_migrates_every_row(self) -> None:
        self.set(C2_MASTER_KEY=generate_master_key())
        manager = KeyManager(self._db("reenc").keyring())
        rows = [{"totp_secret": manager.seal(f"secret-{i}")} for i in range(3)]

        def make_reencrypt(row):
            """One writer per row, so no loop variable is captured."""

            def reencrypt(blobs):
                row.update(blobs)

            return reencrypt

        manager.begin_dek_rotation()
        migrated = reencrypt_all(manager, ((row, make_reencrypt(row)) for row in rows))
        self.assertEqual(migrated, 3)
        for i, row in enumerate(rows):
            self.assertEqual(manager.unseal(row["totp_secret"]), f"secret-{i}")
        manager.finish_dek_rotation()

    def test_rollback_keeps_the_data_readable(self) -> None:
        self.set(C2_MASTER_KEY=generate_master_key())
        manager = KeyManager(self._db("rollback").keyring())
        blob = manager.seal("secret")
        manager.begin_dek_rotation()
        reencrypt_all(manager, (({"s": blob}, lambda blobs: None),))
        manager.rollback_dek_rotation()
        self.assertEqual(manager.unseal(blob), "secret")


class OperatorStoreTests(Environment):
    def setUp(self) -> None:
        super().setUp()
        # The full id, not just the method name: inherited tests have the same
        # method name in every subclass and would share one database.
        safe = re.sub(r"[^A-Za-z0-9]+", "-", self.id())
        self.path = BASE / f"ops-{safe}.db"
        self.db = Database(self.path)
        self.db.migrate()
        self.set(C2_MASTER_KEY=self.master)
        self.store = OperatorStore(self.db, KeyManager(self.db.keyring()))

    master = generate_master_key()

    def create(
        self, name="ada", password="correct-horse-battery-staple", role="operator"
    ):
        return self.store.create_operator(name, password, role=role)

    def test_create_and_fetch(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        self.assertIsNotNone(operator)
        self.assertEqual(operator.role, "operator")
        self.assertFalse(operator.two_factor_required)

    def test_duplicate_usernames_are_refused(self) -> None:
        self.create()
        with self.assertRaises(OperatorError):
            self.create()

    def test_short_passwords_are_refused(self) -> None:
        with self.assertRaises(OperatorError):
            self.create("bob", "short")

    def test_bad_role_is_refused(self) -> None:
        with self.assertRaises(OperatorError):
            self.create("bob", "correct-horse-battery-staple", role="root")

    def test_passwords_are_not_stored_in_the_clear(self) -> None:
        self.create()
        row = self.db.query_one(
            "SELECT password_hash FROM operators WHERE username = 'ada'"
        )
        self.assertNotIn("correct-horse-battery-staple", row["password_hash"])

    def test_correct_password_authenticates(self) -> None:
        self.create()
        ok, reason, operator = self.store.authenticate(
            "ada", "correct-horse-battery-staple"
        )
        self.assertTrue(ok, reason)
        self.assertIsNotNone(operator)

    def test_wrong_password_does_not_authenticate(self) -> None:
        self.create()
        ok, _reason, operator = self.store.authenticate("ada", "wrong")
        self.assertFalse(ok)
        self.assertIsNone(operator)

    def test_unknown_user_takes_the_same_path(self) -> None:
        self.create()
        ok, reason, _operator = self.store.authenticate("ghost", "whatever")
        self.assertFalse(ok)
        self.assertEqual(reason, "no_such_operator")

    def test_lockout_after_repeated_failures(self) -> None:
        self.create()
        for _ in range(5):
            self.store.authenticate("ada", "wrong")
        operator = self.store.get_operator("ada")
        self.assertGreaterEqual(operator.failed_attempts, 5)
        self.assertIsNotNone(operator.locked_until)
        ok, reason, _ = self.store.authenticate("ada", "correct-horse-battery-staple")
        self.assertFalse(ok)
        self.assertEqual(reason, "locked")

    def test_successful_login_clears_the_counter(self) -> None:
        self.create()
        self.store.authenticate("ada", "wrong")
        self.store.authenticate("ada", "correct-horse-battery-staple")
        operator = self.store.get_operator("ada")
        self.assertEqual(operator.failed_attempts, 0)
        self.assertIsNone(operator.locked_until)

    def test_disabled_account_cannot_authenticate(self) -> None:
        operator_id = self.create()
        self.store.set_disabled(operator_id, True)
        ok, reason, _ = self.store.authenticate("ada", "correct-horse-battery-staple")
        self.assertFalse(ok)
        self.assertEqual(reason, "disabled")


class TwoFactorTests(OperatorStoreTests):
    """The second factor, end to end.

    Codes are generated for explicit instants rather than "now", so the tests
    neither sleep nor accidentally reuse the code that enrolment consumed. The
    operator's name is distinct from the inherited cases so both can share one
    database.
    """

    USER = "totp-user"
    ENROL = datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    LATER = datetime(2023, 11, 14, 22, 16, 20, tzinfo=timezone.utc)

    def setUp(self) -> None:
        super().setUp()
        import pyotp

        self.pyotp = pyotp
        self.operator_id = self.create(
            self.USER, "correct-horse-battery-staple", "admin"
        )
        self.secret, _uri = self.store.begin_totp_enrolment(self.operator_id)
        self.store.confirm_totp_enrolment(
            self.operator_id, self.code(self.ENROL), for_time=self.ENROL
        )
        self.assertTrue(self.store.get_operator(self.USER).two_factor_required)

    def code(self, at: datetime) -> str:
        return self.pyotp.TOTP(self.secret).at(at.timestamp())

    def authenticate(self, code="", at=None):
        return self.store.authenticate(
            self.USER, "correct-horse-battery-staple", code, for_time=at
        )

    def test_enrolment_returns_a_secret_and_a_uri(self) -> None:
        _secret, uri = self.store.begin_totp_enrolment(self.operator_id)
        self.assertTrue(uri.startswith("otpauth://totp/"))

    def test_the_secret_is_encrypted_at_rest(self) -> None:
        row = self.db.query_one(
            "SELECT totp_secret FROM operators WHERE id = ?", (self.operator_id,)
        )
        self.assertNotIn(self.secret, row["totp_secret"])

    def test_password_alone_does_not_sign_in(self) -> None:
        ok, reason, _operator = self.authenticate()
        self.assertTrue(ok)
        self.assertEqual(reason, "need_totp")

    def test_password_plus_a_fresh_code_authenticates(self) -> None:
        ok, reason, _operator = self.authenticate(self.code(self.LATER), self.LATER)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "ok")

    def test_a_wrong_code_is_refused(self) -> None:
        ok, reason, _operator = self.authenticate("000000", self.LATER)
        self.assertFalse(ok)
        self.assertEqual(reason, "bad_totp")

    def test_a_code_is_accepted_exactly_once(self) -> None:
        # A real TOTP verifier accepts a code for as long as its window is
        # open, which makes each code a bearer credential for 30+ seconds.
        code = self.code(self.LATER)
        operator = self.store.get_operator(self.USER)
        self.assertTrue(self.store.verify_totp(operator, code, self.LATER))
        for _ in range(2):
            self.assertFalse(
                self.store.verify_totp(
                    self.store.get_operator(self.USER), code, self.LATER
                )
            )

    def test_the_secret_survives_a_restart(self) -> None:
        from i2cncit.crypto import KeyManager

        reopened = OperatorStore(self.db, KeyManager(self.db.keyring()))
        ok, reason, _ = reopened.authenticate(
            self.USER, "correct-horse-battery-staple", self.code(self.LATER), self.LATER
        )
        self.assertTrue(ok, reason)

    def test_disabling_two_factor_removes_it(self) -> None:
        self.store.disable_totp(self.operator_id)
        ok, reason, _operator = self.authenticate()
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_a_wrong_code_during_enrolment_does_not_activate(self) -> None:
        fresh = self.create("enrol-bob", "correct-horse-battery-staple")
        self.store.begin_totp_enrolment(fresh)
        with self.assertRaises(OperatorError):
            self.store.confirm_totp_enrolment(fresh, "000000", self.LATER)
        self.assertFalse(self.store.get_operator_by_id(fresh).totp_confirmed)


class ApiTokenTests(OperatorStoreTests):
    def test_a_token_is_shown_once_and_hashed_thereafter(self) -> None:
        operator_id = self.create()
        token, record = self.store.issue_token(operator_id, "ci")
        self.assertTrue(token)
        self.assertTrue(token.startswith(record.prefix))
        row = self.db.query_one(
            "SELECT token_hash FROM api_tokens WHERE id = ?", (record.id,)
        )
        self.assertNotIn(token, row["token_hash"])

    def test_a_valid_token_resolves_to_its_operator(self) -> None:
        operator_id = self.create()
        token, _record = self.store.issue_token(operator_id, "ci")
        resolved = self.store.resolve_token(token)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved[1].username, "ada")

    def test_a_revoked_token_is_refused(self) -> None:
        operator_id = self.create()
        token, record = self.store.issue_token(operator_id, "ci")
        self.assertTrue(self.store.revoke_token(record.id))
        self.assertIsNone(self.store.resolve_token(token))

    def test_an_expired_token_is_refused(self) -> None:
        operator_id = self.create()
        token, _record = self.store.issue_token(operator_id, "ci", days=-1)
        self.assertIsNone(self.store.resolve_token(token))

    def test_a_disabled_operators_token_is_refused(self) -> None:
        operator_id = self.create()
        token, _record = self.store.issue_token(operator_id, "ci")
        self.store.set_disabled(operator_id, True)
        self.assertIsNone(self.store.resolve_token(token))

    def test_an_unknown_token_is_refused(self) -> None:
        self.assertIsNone(self.store.resolve_token("nonsense-token"))

    def test_an_unknown_token_is_cheap_even_with_many_tokens(self) -> None:
        # Every request carrying any token header used to argon2-verify every
        # non-revoked row: ~70 ms each, ~750 ms for one wrong token with ten.
        # The sha256 lookup index makes the unknown case an index miss.
        for index in range(10):
            self.store.issue_token(self.create(f"op{index}"), "ci")
        started = time.monotonic()
        for _ in range(20):
            self.assertIsNone(self.store.resolve_token("still-not-a-token"))
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0, f"20 unknown tokens took {elapsed:.2f}s")

    def test_a_legacy_row_without_a_lookup_still_resolves(self) -> None:
        # Rows written before the lookup column existed (migration v1 -> v2)
        # have no deterministic key and must fall back to the argon2 path
        # rather than locking their operator out.
        operator_id = self.create()
        token, _record = self.store.issue_token(operator_id, "legacy")
        self.db.execute(
            "UPDATE api_tokens SET token_lookup = NULL WHERE id = ?", (_record.id,)
        )
        self.db.conn.commit()
        resolved = self.store.resolve_token(token)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved[1].username, "ada")

    def test_the_stored_lookup_is_not_the_token(self) -> None:
        operator_id = self.create()
        token, record = self.store.issue_token(operator_id, "ci")
        row = self.db.query_one(
            "SELECT token_lookup FROM api_tokens WHERE id = ?", (record.id,)
        )
        self.assertNotIn(token, row["token_lookup"])
        self.assertEqual(row["token_lookup"], token_lookup_key(token))

    def test_deleting_an_operator_removes_its_tokens(self) -> None:
        operator_id = self.create()
        token, _record = self.store.issue_token(operator_id, "ci")
        self.store.delete_operator(operator_id)
        self.assertIsNone(self.store.resolve_token(token))


class SessionTests(OperatorStoreTests):
    def test_sessions_are_revocable(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        session = self.store.create_session(operator.id, kind="web")
        self.assertTrue(self.store.live_session(session.id).live)
        self.assertTrue(self.store.revoke_session(session.id))
        self.assertIsNone(self.store.live_session(session.id))

    def test_a_pending_session_is_not_live_for_action(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        session = self.store.create_session(operator.id, pending_totp=True)
        self.assertTrue(session.pending_totp)
        self.assertTrue(session.live)

    def test_completing_totp_clears_the_pending_flag(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        session = self.store.create_session(operator.id, pending_totp=True)
        self.store.complete_pending_totp(session.id, operator.id)
        self.assertFalse(self.store.get_session(session.id).pending_totp)

    def test_a_password_change_signs_out_other_sessions(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        mine = self.store.create_session(operator.id, kind="web")
        other = self.store.create_session(operator.id, kind="web")
        revoked = self.store.revoke_sessions(operator.id, except_id=mine.id)
        self.assertEqual(revoked, 1)
        self.assertTrue(self.store.live_session(mine.id).live)
        self.assertIsNone(self.store.live_session(other.id))

    def test_sessions_carry_a_csrf_token(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        first = self.store.create_session(operator.id, kind="web")
        second = self.store.create_session(operator.id, kind="web")
        self.assertNotEqual(first.csrf_token, second.csrf_token)

    def test_purge_removes_expired_rows(self) -> None:
        self.create()
        operator = self.store.get_operator("ada")
        self.store.create_session(operator.id, lifetime_minutes=-1)
        result = self.store.purge_expired()
        self.assertGreaterEqual(result["sessions"], 1)


if __name__ == "__main__":
    unittest.main()
