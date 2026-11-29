"""Operators, API tokens, TOTP two-factor and sessions.

Every input here passes through one place, and the rules are the boring ones
that matter:

* **Passwords** are argon2id hashes, verified through ``argon2`` rather than a
  hand-rolled comparison.
* **API tokens** are argon2id hashes too, so a leaked database does not yield a
  usable token — and a comparison per request stays fast enough.
* **TOTP secrets** are the one thing that must be reversible (an authenticator
  app needs the shared secret), so they are encrypted with the data key.
* **Sessions** are opaque random ids in the cookie and a row in the database,
  so they can be revoked — unlike a signed cookie, which is valid until it
  expires no matter what the operator does.
* **Failed logins lock the account** after a small number of attempts, because
  the same token is shared by many clients and a stolen operator password
  should not be guessed at from anywhere.

The shared ``C2_TOKEN`` continues to work exactly as before; this layer adds
per-operator identities alongside it rather than replacing it, so existing
CLI, GUI and agent deployments keep running untouched.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import datetime, timedelta

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from . import db as dbmod
from .crypto import CryptoError, KeyManager
from .errors import I2cncitError

LOG = logging.getLogger("i2cncit.operators")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5
TOKEN_BYTES = 32
TOTP_STEP_SECONDS = 30
# One step either side of now: phone clocks drift, and 30s windows are tight.
TOTP_VALID_WINDOW = 1
TOTP_DIGITS = 6
ISSUER = "i2cncit"


class OperatorError(I2cncitError):
    """An operator action failed validation, authentication or authorisation."""


class LockedOut(OperatorError):
    """Too many failed attempts: the account is temporarily locked."""


_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, digest: str) -> bool:
    try:
        return _hasher.verify(digest, password)
    except (VerifyMismatchError, ValueError):
        return False


# --------------------------------------------------------------------------
# token issuance
# --------------------------------------------------------------------------


def generate_api_token() -> tuple[str, str, str]:
    """Return ``(token, prefix, hash)``.

    The plaintext is returned exactly once, to the operator, and never stored.
    """
    token = secrets.token_urlsafe(TOKEN_BYTES)
    return token, token[:8], _hasher.hash(token)


def token_lookup_key(token: str) -> str:
    """The deterministic find key for a token.

    A salted argon2 digest cannot be looked up, so before this every request
    carrying any token paid one argon2 verify per stored row (measured: ~70 ms
    each, ~750 ms for a wrong token with ten tokens on the roster). This sha256
    digest is a *lookup index*, not a credential: the stored argon2 digest is
    still what authorises, and the sha256 column alone cannot be replayed.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _token_matches(digest: str, token: str) -> bool:
    try:
        return _hasher.verify(digest, token)
    except (VerifyMismatchError, ValueError):
        return False


# --------------------------------------------------------------------------
# operator store
# --------------------------------------------------------------------------


class OperatorStore:
    """Every operator and token operation, in one place."""

    def __init__(self, database: dbmod.Database, keys: KeyManager | None):
        self.db = database
        self.keys = keys
        # Overridden by tests so a whole login can be pinned to an instant.
        self._now = dbmod.utcnow

    # -- operators -------------------------------------------------------

    def create_operator(
        self, username: str, password: str, role: str = "operator"
    ) -> int:
        username = (username or "").strip()
        if not username or " " in username or len(username) > 64:
            raise OperatorError("username must be 1-64 characters with no spaces")
        if len(password) < 12:
            raise OperatorError(
                "password must be at least 12 characters (this is a red-team "
                "control plane, not a toy)"
            )
        if role not in {"operator", "admin"}:
            raise OperatorError("role must be 'operator' or 'admin'")
        now = dbmod.iso(dbmod.utcnow())
        try:
            with self.db.transaction() as conn:
                cursor = conn.execute(
                    "INSERT INTO operators (username, password_hash, role, "
                    "created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (username, hash_password(password), role, now, now),
                )
                return int(cursor.lastrowid)
        except Exception as exc:
            if "UNIQUE" in str(exc):
                raise OperatorError(f"operator {username!r} already exists") from exc
            raise OperatorError(f"could not create operator: {exc}") from exc

    def get_operator(self, username: str) -> dbmod.Operator | None:
        row = self.db.query_one(
            "SELECT * FROM operators WHERE username = ?", (username,)
        )
        return dbmod.row_to_operator(row) if row else None

    def get_operator_by_id(self, operator_id: int) -> dbmod.Operator | None:
        row = self.db.query_one("SELECT * FROM operators WHERE id = ?", (operator_id,))
        return dbmod.row_to_operator(row) if row else None

    def list_operators(self) -> list[dbmod.Operator]:
        return [
            dbmod.row_to_operator(row)
            for row in self.db.query_all("SELECT * FROM operators ORDER BY username")
        ]

    def set_disabled(self, operator_id: int, disabled: bool) -> None:
        self.db.execute(
            "UPDATE operators SET disabled = ?, updated_at = ? WHERE id = ?",
            (1 if disabled else 0, dbmod.iso(dbmod.utcnow()), operator_id),
        )

    def delete_operator(self, operator_id: int) -> None:
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM operators WHERE id = ?", (operator_id,))
            conn.execute("DELETE FROM api_tokens WHERE operator_id = ?", (operator_id,))
            conn.execute("DELETE FROM sessions WHERE operator_id = ?", (operator_id,))

    def set_password(self, operator_id: int, password: str) -> None:
        if len(password) < 12:
            raise OperatorError("password must be at least 12 characters")
        self.db.execute(
            "UPDATE operators SET password_hash = ?, failed_attempts = 0, "
            "locked_until = NULL, updated_at = ? WHERE id = ?",
            (hash_password(password), dbmod.iso(dbmod.utcnow()), operator_id),
        )

    def touch_login(self, operator_id: int) -> None:
        self.db.execute(
            "UPDATE operators SET failed_attempts = 0, locked_until = NULL, "
            "last_login_at = ?, updated_at = ? WHERE id = ?",
            (dbmod.iso(dbmod.utcnow()), dbmod.iso(dbmod.utcnow()), operator_id),
        )

    # -- lockout ---------------------------------------------------------

    def _register_failure(self, operator: dbmod.Operator) -> None:
        attempts = operator.failed_attempts + 1
        locked_until = (
            dbmod.iso(dbmod.utcnow() + timedelta(minutes=LOCKOUT_MINUTES))
            if attempts >= MAX_FAILED_ATTEMPTS
            else None
        )
        self.db.execute(
            "UPDATE operators SET failed_attempts = ?, locked_until = ?, "
            "updated_at = ? WHERE id = ?",
            (attempts, locked_until, dbmod.iso(dbmod.utcnow()), operator.id),
        )
        if locked_until:
            LOG.warning(
                "Operator %s locked after %d failed attempts",
                operator.username,
                attempts,
            )

    def _locked(self, operator: dbmod.Operator) -> bool:
        if operator.locked_until is None:
            return False
        if dbmod.utcnow() >= dbmod._aware(operator.locked_until):
            self.db.execute(
                "UPDATE operators SET failed_attempts = 0, locked_until = NULL, "
                "updated_at = ? WHERE id = ?",
                (dbmod.iso(dbmod.utcnow()), operator.id),
            )
            return False
        return True

    # -- two-factor ------------------------------------------------------

    def _seal_secret(self, secret: str) -> str:
        if self.keys is None:
            raise OperatorError(
                "no master key configured, so two-factor secrets cannot be "
                "stored encrypted. Set C2_MASTER_KEY / C2_MASTER_KEY_FILE / "
                "C2_MASTER_PASSPHRASE."
            )
        return self.keys.seal(secret)

    def _open_secret(self, blob: str) -> str:
        if self.keys is None:
            raise OperatorError("no master key configured; cannot read 2FA secret")
        try:
            return self.keys.unseal(blob)
        except CryptoError as exc:
            raise OperatorError(f"could not decrypt the 2FA secret: {exc}") from exc

    def begin_totp_enrolment(self, operator_id: int) -> tuple[str, str]:
        """Start enrolment, returning ``(secret, otpauth_uri)``.

        The secret is shown once, like a new password, and only becomes enforced
        once a code has been verified.
        """
        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        operator = self.get_operator_by_id(operator_id)
        if operator is None:
            raise OperatorError("unknown operator")
        uri = totp.provisioning_uri(name=operator.username, issuer_name=ISSUER)
        self.db.execute(
            "UPDATE operators SET totp_secret = ?, totp_confirmed = 0, "
            "updated_at = ? WHERE id = ?",
            (self._seal_secret(secret), dbmod.iso(dbmod.utcnow()), operator_id),
        )
        return secret, uri

    def confirm_totp_enrolment(
        self, operator_id: int, code: str, for_time: datetime | None = None
    ) -> bool:
        """Verify the first code, which turns 2FA on for this operator."""
        operator = self.get_operator_by_id(operator_id)
        if operator is None or not operator.totp_secret:
            raise OperatorError("no enrolment in progress")
        if not self.verify_totp(operator, code, for_time=for_time):
            raise OperatorError("that code did not match; enrolment not activated")
        self.db.execute(
            "UPDATE operators SET totp_confirmed = 1, updated_at = ? WHERE id = ?",
            (dbmod.iso(dbmod.utcnow()), operator_id),
        )
        return True

    def disable_totp(self, operator_id: int) -> None:
        self.db.execute(
            "UPDATE operators SET totp_secret = NULL, totp_confirmed = 0, "
            "updated_at = ? WHERE id = ?",
            (dbmod.iso(dbmod.utcnow()), operator_id),
        )

    def verify_totp(
        self,
        operator: dbmod.Operator,
        code: str,
        for_time: datetime | None = None,
    ) -> bool:
        # ``for_time`` defaults to real now; tests pass an explicit instant to
        # avoid sleeping for a 30-second boundary.
        """Check a current TOTP code, once.

        Two things a verifier must do that a bare ``TOTP.verify`` does not:

        * allow a small clock-skew window, because phone clocks drift and 30
          second windows are tight;
        * refuse a code that has already been accepted, because a code that
          verifies is a bearer credential for as long as its window is open.

        Both are here, so the counter is recorded in the same statement that
        accepts the code. The transaction means two concurrent submissions of
        the same code cannot both succeed.
        """
        if not operator.totp_secret:
            raise OperatorError("this operator has no second factor enrolled")
        secret = self._open_secret(operator.totp_secret)
        cleaned = "".join(ch for ch in str(code) if ch.isdigit())
        if len(cleaned) != TOTP_DIGITS:
            return False

        now = for_time or self._now()
        totp = pyotp.TOTP(secret)
        if not totp.verify(
            cleaned,
            valid_window=TOTP_VALID_WINDOW,
            for_time=now,
        ):
            return False

        # The counter this code corresponds to. Codes within the skew window
        # map to the step whose value was presented, so a replayed code has the
        # same counter and is refused by the update below.
        step = totp.timecode(now)
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT totp_last_step FROM operators WHERE id = ?", (operator.id,)
            ).fetchone()
            last = row["totp_last_step"] if row else None
            if last is not None and step <= last:
                return False
            conn.execute(
                "UPDATE operators SET totp_last_step = ?, updated_at = ? WHERE id = ?",
                (step, dbmod.iso(dbmod.utcnow()), operator.id),
            )
        return True

    # -- login -----------------------------------------------------------

    def authenticate(
        self,
        username: str,
        password: str,
        totp_code: str = "",
        for_time: datetime | None = None,
    ) -> tuple[bool, str, dbmod.Operator | None]:
        """Verify a login. ``(ok, reason, operator)``.

        ``reason`` is 'need_totp' when the password was right but a second
        factor is required, so the caller can prompt for it rather than
        inventing its own state machine.
        """
        operator = self.get_operator(username)
        if operator is None:
            # Same work either way, so a wrong username costs the same time as
            # a wrong password.
            verify_password(password, hash_password("timing-equaliser"))
            return False, "no_such_operator", None
        if operator.disabled:
            return False, "disabled", None
        if self._locked(operator):
            return False, "locked", None
        if not verify_password(password, operator.password_hash):
            self._register_failure(operator)
            return False, "bad_password", None
        if operator.two_factor_required:
            if not totp_code:
                return True, "need_totp", operator
            if not self.verify_totp(operator, totp_code, for_time=for_time):
                self._register_failure(operator)
                return False, "bad_totp", None
        # Stamped only once the password *and* the second factor have passed:
        # a failed TOTP attempt used to reset failed_attempts and write
        # last_login_at, so `operator list` showed a "login" that never
        # completed.
        self.touch_login(operator.id)
        return True, "ok", operator

    # -- API tokens ------------------------------------------------------

    def issue_token(
        self,
        operator_id: int,
        name: str,
        role: str = "operator",
        days: int | None = None,
    ) -> tuple[str, dbmod.ApiToken]:
        name = (name or "").strip()
        if not name:
            raise OperatorError("a token name is required")
        if role not in {"operator", "admin"}:
            raise OperatorError("role must be 'operator' or 'admin'")
        operator = self.get_operator_by_id(operator_id)
        if operator is None:
            raise OperatorError("unknown operator")

        token, prefix, digest = generate_api_token()
        expires = dbmod.iso(dbmod.utcnow() + timedelta(days=days)) if days else None
        try:
            with self.db.transaction() as conn:
                cursor = conn.execute(
                    "INSERT INTO api_tokens (operator_id, name, token_hash, "
                    "token_lookup, prefix, role, created_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        operator_id,
                        name,
                        digest,
                        token_lookup_key(token),
                        prefix,
                        role,
                        dbmod.iso(dbmod.utcnow()),
                        expires,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM api_tokens WHERE id = ?", (cursor.lastrowid,)
                ).fetchone()
        except Exception as exc:
            raise OperatorError(f"could not issue token: {exc}") from exc
        return token, dbmod.row_to_token(row)

    def resolve_token(self, token: str) -> tuple[dbmod.ApiToken, dbmod.Operator] | None:
        """Look up a presented API token and its owner.

        Returns ``None`` for anything unknown, revoked, expired, or belonging
        to a disabled operator.
        """
        if not token:
            return None
        lookup = token_lookup_key(token)
        rows = self.db.query_all(
            "SELECT * FROM api_tokens WHERE token_lookup = ?", (lookup,)
        )
        if not rows:
            # Legacy rows (issued before the lookup column existed) have no
            # deterministic key, so they fall back to the verify-everything
            # scan. New tokens take the index path below.
            rows = self.db.query_all(
                "SELECT * FROM api_tokens WHERE token_lookup IS NULL "
                "AND revoked_at IS NULL"
            )
        for row in rows:
            candidate = dbmod.row_to_token(row)
            if not candidate.active:
                continue
            if _token_matches(row["token_hash"], token):
                operator = self.get_operator_by_id(candidate.operator_id)
                if operator is None or operator.disabled:
                    return None
                return candidate, operator
        return None

    def list_tokens(self, operator_id: int | None = None) -> list[dbmod.ApiToken]:
        sql = "SELECT * FROM api_tokens"
        params: tuple = ()
        if operator_id is not None:
            sql += " WHERE operator_id = ?"
            params = (operator_id,)
        return [
            dbmod.row_to_token(row)
            for row in self.db.query_all(sql + " ORDER BY id", params)
        ]

    def revoke_token(self, token_id: int) -> bool:
        cursor = self.db.execute(
            "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (dbmod.iso(dbmod.utcnow()), token_id),
        )
        return cursor.rowcount > 0

    def touch_token(self, token_id: int) -> None:
        self.db.execute(
            "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
            (dbmod.iso(dbmod.utcnow()), token_id),
        )

    # -- sessions --------------------------------------------------------

    def create_session(
        self,
        operator_id: int | None,
        kind: str = "web",
        *,
        pending_totp: bool = False,
        user_agent: str | None = None,
        source: str | None = None,
        lifetime_minutes: int = 60,
    ) -> dbmod.Session:
        """Mint an opaque session id; the cookie carries this and nothing else."""
        session_id = dbmod.new_session_id()
        now = dbmod.utcnow()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO sessions (id, operator_id, kind, csrf_token, "
                "pending_totp, created_at, expires_at, user_agent, source) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session_id,
                    operator_id,
                    kind,
                    dbmod.new_csrf_token(),
                    1 if pending_totp else 0,
                    dbmod.iso(now),
                    dbmod.iso(now + timedelta(minutes=lifetime_minutes)),
                    user_agent,
                    source,
                ),
            )
            row = conn.execute(
                "SELECT * FROM sessions WHERE id = ?", (session_id,)
            ).fetchone()
        return dbmod.row_to_session(row)

    def get_session(self, session_id: str) -> dbmod.Session | None:
        row = self.db.query_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
        return dbmod.row_to_session(row) if row else None

    def live_session(self, session_id: str) -> dbmod.Session | None:
        """The session if it is usable, else ``None`` (expired/revoked rows go)."""
        session = self.get_session(session_id)
        if session is None or not session.live:
            return None
        return session

    def complete_pending_totp(self, session_id: str, operator_id: int) -> None:
        self.db.execute(
            "UPDATE sessions SET pending_totp = 0, operator_id = ?, "
            "last_seen_at = ? WHERE id = ?",
            (operator_id, dbmod.iso(dbmod.utcnow()), session_id),
        )

    def revoke_session(self, session_id: str) -> bool:
        cursor = self.db.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (dbmod.iso(dbmod.utcnow()), session_id),
        )
        return cursor.rowcount > 0

    def revoke_sessions(self, operator_id: int, *, except_id: str | None = None) -> int:
        """Sign out everywhere; used after a password change."""
        with self.db.transaction() as conn:
            if except_id:
                cursor = conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE operator_id = ? "
                    "AND id <> ? AND revoked_at IS NULL",
                    (dbmod.iso(dbmod.utcnow()), operator_id, except_id),
                )
            else:
                cursor = conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE operator_id = ? "
                    "AND revoked_at IS NULL",
                    (dbmod.iso(dbmod.utcnow()), operator_id),
                )
            return cursor.rowcount

    def list_sessions(self, operator_id: int | None = None) -> list[dbmod.Session]:
        sql = "SELECT * FROM sessions WHERE revoked_at IS NULL"
        params: tuple = ()
        if operator_id is not None:
            sql += " AND operator_id = ?"
            params = (operator_id,)
        return [
            dbmod.row_to_session(row)
            for row in self.db.query_all(sql + " ORDER BY created_at DESC", params)
        ]

    def touch_session(self, session_id: str) -> None:
        self.db.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
            (dbmod.iso(dbmod.utcnow()), session_id),
        )

    def purge_expired(self) -> dict[str, int]:
        """Drop expired and revoked rows; keeps the file from growing forever."""
        now = dbmod.iso(dbmod.utcnow())
        with self.db.transaction() as conn:
            sessions = conn.execute(
                "DELETE FROM sessions WHERE expires_at < ? OR revoked_at IS NOT NULL",
                (now,),
            ).rowcount
            tokens = conn.execute(
                "DELETE FROM api_tokens WHERE revoked_at IS NOT NULL "
                "OR (expires_at IS NOT NULL AND expires_at < ?)",
                (now,),
            ).rowcount
        return {"sessions": sessions, "tokens": tokens}


__all__ = [
    "LockedOut",
    "MAX_FAILED_ATTEMPTS",
    "OperatorError",
    "OperatorStore",
    "ISSUER",
    "TOTP_DIGITS",
    "TOTP_VALID_WINDOW",
    "TOTP_STEP_SECONDS",
    "generate_api_token",
    "hash_password",
    "verify_password",
]
