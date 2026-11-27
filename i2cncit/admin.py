"""Local administration and maintenance commands.

These operate on the database *file* rather than over HTTP, for three reasons:
key rotation must work while the server is stopped, operator creation must not
require a running server, and `docker compose exec` should mean "do it inside
the container" without a second process to talk to.

Nothing here is a substitute for the audit trail: every command that changes
state records what it did, and the ones that mint credentials print them once
and never again.
"""

from __future__ import annotations

import contextlib
import getpass
import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .crypto import CryptoError, KeyManager, generate_master_key
from .db import Database
from .operators import MAX_FAILED_ATTEMPTS, OperatorStore

LOG = logging.getLogger("i2cncit.admin")


class AdminError(Exception):
    """A local admin command failed, for a reason worth showing."""


@dataclass
class LocalStores:
    """Everything a maintenance command needs, opened against one database."""

    database: Database
    keys: KeyManager
    store: OperatorStore
    settings: Any = None

    def close(self) -> None:
        self.database.close()


def open_stores(settings) -> LocalStores:
    """Open the database directly, requiring a master key if secrets exist."""
    if not settings.db_enabled:
        raise AdminError(
            "the operator database is disabled (C2_DB_ENABLED=0); nothing to administer"
        )
    database = Database(settings.db_file)
    database.migrate()
    keys = database.key_manager()
    return LocalStores(database, keys, OperatorStore(database, keys), settings)


def require_master_key(stores: LocalStores) -> KeyManager:
    """Refuse before doing anything, rather than half-way through."""
    if not stores.keys.ready:
        raise AdminError(
            "no master key configured. Set C2_MASTER_KEY, "
            "C2_MASTER_KEY_FILE or C2_MASTER_PASSPHRASE."
        )
    return stores.keys


def read_secret_file(path: str, what: str) -> str:
    """A secret from a file. Trailing newlines are stripped, nothing else."""
    try:
        value = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise AdminError(f"could not read {what} file: {exc}") from exc
    value = value.strip("\n").rstrip("\r").strip()
    if not value:
        raise AdminError(f"{what} file is empty")
    return value


def read_secret_stdin(what: str) -> str:
    """A secret piped on stdin, so it never reaches argv or history."""
    value = sys.stdin.readline().strip()
    if not value:
        raise AdminError(f"no {what} on stdin")
    return value


def _one_of(stdin_flag: bool, path_value: str, stdin_name: str, file_name: str) -> None:
    """Refuse two ways of supplying the same secret at once.

    Left as is, one silently wins and the operator believes the value they
    checked in the file was the one used.
    """
    if stdin_flag and path_value:
        raise AdminError(f"pass either {stdin_name} or {file_name}, not both")
    if stdin_flag and sys.stdin.isatty():
        raise AdminError(
            f"{stdin_name} reads from a pipe, but stdin is a terminal. "
            f"Use a pipe, or pass {file_name}, or omit both to be prompted."
        )


def resolve_password(args) -> str:
    """The password for `operator add` / `operator passwd`.

    Order, and why: stdin or a file first, because both keep the secret out of
    the process table; the interactive prompt otherwise; and never the
    environment, because a long-lived C2_TOKEN or MASTER_KEY is the wrong place
    for a human's password.
    """
    _one_of(
        getattr(args, "password_stdin", False),
        getattr(args, "password_file", ""),
        "--password-stdin",
        "--password-file",
    )
    if getattr(args, "password_stdin", False):
        return read_secret_stdin("password")
    if getattr(args, "password_file", ""):
        return read_secret_file(args.password_file, "password")
    return prompt_password()


def resolve_key(args) -> str:
    """The master key for `db rotate-master`, or "" to generate a fresh one."""
    _one_of(
        getattr(args, "key_stdin", False),
        getattr(args, "key_file", ""),
        "--key-stdin",
        "--key-file",
    )
    if getattr(args, "key_stdin", False):
        return read_secret_stdin("master key")
    if getattr(args, "key_file", ""):
        return read_secret_file(args.key_file, "master key")
    return ""


def prompt_password() -> str:
    """A password from the terminal, not the command line or the environment."""
    first = getpass.getpass("Password: ")
    if not first:
        raise AdminError("a password is required")
    second = getpass.getpass("Confirm: ")
    if first != second:
        raise AdminError("the two passwords did not match")
    return first


# --------------------------------------------------------------------------
# operators
# --------------------------------------------------------------------------


def cmd_operator_add(
    stores: LocalStores, username: str, password: str = "", *, role: str = "operator"
) -> int:
    require_master_key(stores)
    username = (username or "").strip()
    if not username:
        raise AdminError("a username is required")
    if not password:
        password = prompt_password()
    operator_id = stores.store.create_operator(username, password, role=role)
    print(f"created operator {operator_id}: {username} ({role})")
    return 0


def cmd_operator_list(stores: LocalStores) -> int:
    operators = stores.store.list_operators()
    if not operators:
        print("no operators")
        return 0
    for operator in operators:
        state = []
        if operator.disabled:
            state.append("disabled")
        if operator.two_factor_required:
            state.append("2fa")
        if operator.failed_attempts:
            state.append(f"{operator.failed_attempts} failed")
        if operator.locked_until:
            state.append("locked")
        flags = f" [{', '.join(state)}]" if state else ""
        last = operator.last_login_at.isoformat() if operator.last_login_at else "never"
        print(
            f"{operator.id:>4}  {operator.username:<32} {operator.role:<9} "
            f"last login {last}{flags}"
        )
    return 0


def cmd_operator_disable(
    stores: LocalStores, username: str, *, enable: bool = False
) -> int:
    operator = stores.store.get_operator(username)
    if operator is None:
        raise AdminError(f"no operator named {username!r}")
    stores.store.set_disabled(operator.id, not enable)
    print(f"{'enabled' if enable else 'disabled'} {username}")
    return 0


def cmd_operator_passwd(
    stores: LocalStores, username: str, *, password: str = ""
) -> int:
    require_master_key(stores)
    operator = stores.store.get_operator(username)
    if operator is None:
        raise AdminError(f"no operator named {username!r}")
    if not password:
        password = prompt_password()
    stores.store.set_password(operator.id, password)
    revoked = stores.store.revoke_sessions(operator.id)
    print(f"password changed for {username}; {revoked} session(s) revoked")
    return 0


def cmd_operator_totp(
    stores: LocalStores, username: str, *, remove: bool = False
) -> int:
    require_master_key(stores)
    operator = stores.store.get_operator(username)
    if operator is None:
        raise AdminError(f"no operator named {username!r}")
    if remove:
        stores.store.disable_totp(operator.id)
        print(f"two-factor disabled for {username}")
        return 0
    secret, uri = stores.store.begin_totp_enrolment(operator.id)
    print("Add this to an authenticator app, then verify a code to switch it on:")
    print(f"  secret: {secret}")
    print(f"  uri:    {uri}")
    print(f"Then:    cli.py operator totp-verify {username}")
    return 0


def cmd_operator_totp_verify(stores: LocalStores, username: str, code: str) -> int:
    require_master_key(stores)
    operator = stores.store.get_operator(username)
    if operator is None:
        raise AdminError(f"no operator named {username!r}")
    if not stores.store.confirm_totp_enrolment(operator.id, code):
        raise AdminError("that code did not match; enrolment not activated")
    print(f"two-factor enabled for {username}")
    return 0


def cmd_operator_totp_disable(stores: LocalStores, username: str) -> int:
    return cmd_operator_totp(stores, username, remove=True)


def cmd_operator_delete(stores: LocalStores, username: str) -> int:
    operator = stores.store.get_operator(username)
    if operator is None:
        raise AdminError(f"no operator named {username!r}")
    tokens = len(stores.store.list_tokens(operator.id))
    sessions = len(stores.store.list_sessions(operator.id))
    stores.store.delete_operator(operator.id)
    print(f"deleted {username} and {tokens} token(s), ended {sessions} session(s)")
    return 0


# --------------------------------------------------------------------------
# tokens
# --------------------------------------------------------------------------


def cmd_token_issue(
    stores: LocalStores,
    username: str,
    name: str,
    *,
    days: int = 0,
    role: str = "operator",
) -> str:
    operator = stores.store.get_operator(username)
    if operator is None:
        raise AdminError(f"no operator named {username!r}")
    token, record = stores.store.issue_token(
        operator.id, name, role=role, days=days or None
    )
    # Printed once: the database holds a digest, so this is the only time it
    # exists outside the operator's clipboard.
    print(token)
    expires = record.expires_at.isoformat() if record.expires_at else "never"
    print(
        f"issued token {record.prefix}… for {username} as {role}, "
        f"id {record.id}, expires {expires}",
        file=sys.stderr,
    )
    return 0


def cmd_token_list(stores: LocalStores, username: str = "") -> int:
    operator = stores.store.get_operator(username) if username else None
    if username and operator is None:
        raise AdminError(f"no operator named {username!r}")
    tokens = stores.store.list_tokens(operator.id if operator else None)
    if not tokens:
        print("no tokens")
        return 0
    for record in tokens:
        state = []
        if record.revoked:
            state.append("revoked")
        elif record.expired:
            state.append("expired")
        else:
            state.append("active")
        expires = record.expires_at.isoformat() if record.expires_at else "never"
        last = record.last_used_at.isoformat() if record.last_used_at else "never"
        print(
            f"{record.id:>4}  {record.prefix}…  {record.name:<24} "
            f"{record.role:<9} {state[0]:<8} expires {expires} last used {last}"
        )
    return 0


def cmd_token_revoke(stores: LocalStores, token_id: int) -> int:
    if not stores.store.revoke_token(token_id):
        raise AdminError(f"no revocable token {token_id}")
    print(f"revoked token {token_id}")
    return 0


# --------------------------------------------------------------------------
# database and keys
# --------------------------------------------------------------------------


def cmd_db_status(stores: LocalStores) -> int:
    """Everything about the database, without revealing a secret."""
    description = stores.keys.describe()
    print(f"database       {stores.database.path}")
    print(f"master key     {description['master_key_source']}")
    print(
        f"data key       ready={description['ready']} version={description['dek_version']}"
    )
    if description.get("rotating"):
        print("               a key rotation is in progress")
    print(f"operators      {len(stores.store.list_operators())}")
    print(f"api tokens    {len(stores.store.list_tokens())}")
    print(f"live sessions  {len(stores.store.list_sessions())}")
    print(
        f"forum posts    {stores.database.query_one('SELECT COUNT(*) AS n FROM forum_posts')['n']}"
    )
    print(
        f"forum peers    {stores.database.query_one('SELECT COUNT(*) AS n FROM forum_peers')['n']}"
    )
    print(
        f"forum follows  {stores.database.query_one('SELECT COUNT(*) AS n FROM forum_follows')['n']}"
    )
    return 0


def cmd_db_rotate_master(stores: LocalStores, new_key: str = "") -> int:
    keys = require_master_key(stores)
    if keys.rotating:
        raise AdminError(
            "a data-key rotation is in progress; finish or roll it back first"
        )
    if not new_key:
        new_key = generate_master_key()
    try:
        kek = _decode_master_key(new_key)
    except CryptoError as exc:
        raise AdminError(str(exc)) from exc
    keys.rotate_master(kek)
    print("re-wrapped the data key under the new master key")
    print("Update C2_MASTER_KEY to:")
    print(f"  {new_key}")
    return 0


def cmd_db_rotate_dek(stores: LocalStores) -> int:
    keys = require_master_key(stores)
    if keys.rotating:
        raise AdminError(
            "a rotation is already in progress; finish or roll it back first"
        )
    version = keys.begin_dek_rotation()
    rows = _encrypted_rows(stores)
    count = _reencrypt(stores, rows)
    print(f"re-encrypted {count} row(s) under data key version {version}")
    print(
        "Run 'cli.py db finish-rotation' to drop the old key, or "
        "'cli.py db rollback-rotation' to abandon the change."
    )
    return 0


def cmd_db_finish_rotation(stores: LocalStores) -> int:
    if not stores.keys.finish_dek_rotation():
        raise AdminError("no rotation in progress")
    print("rotation finished; the previous data key is now unreadable")
    return 0


def cmd_db_rollback_rotation(stores: LocalStores) -> int:
    if not stores.keys.rollback_dek_rotation():
        raise AdminError("no rotation in progress")
    print("rotation rolled back; the previous data key is primary again")
    return 0


def cmd_db_purge(stores: LocalStores) -> int:
    result = stores.store.purge_expired()
    print(f"purged {result['sessions']} session(s) and {result['tokens']} token(s)")
    return 0


def _with_master_key(master: str):
    """Supply the master key to the constructors inside this scope only.

    Setting a deployment's key as a side effect of a command would be wrong, so
    the environment is restored on the way out. This is only for constructing
    key managers during ``db init``.
    """

    @contextlib.contextmanager
    def scope():
        saved = os.environ.get("C2_MASTER_KEY")
        os.environ["C2_MASTER_KEY"] = master
        try:
            yield
        finally:
            if saved is None:
                os.environ.pop("C2_MASTER_KEY", None)
            else:
                os.environ["C2_MASTER_KEY"] = saved

    return scope()


def cmd_db_init(settings) -> int:
    """Create a database and mint a master key for a fresh deployment.

    Runs before any store is opened, so the file really is new. The key is
    generated and printed here rather than taken from the environment: this is
    the one command whose output is a secret, and it prints exactly once, into
    the terminal, like a new password.
    """
    path = settings.db_file
    if path.exists() and path.stat().st_size > 0:
        raise AdminError(
            f"{path} already exists and is not empty; refusing to overwrite it. "
            "Move it aside if you meant to start over."
        )
    master = generate_master_key()
    database = Database(path)
    try:
        database.migrate()
        with _with_master_key(master):
            database.key_manager()  # mints the keyring under the new key
    finally:
        database.close()

    print(f"created {path}")
    print(
        "Store this master key somewhere you back up: losing it loses every "
        "secret in the database."
    )
    print(f"  {master}")
    print()
    print("Set it in the environment, for example in .env:")
    print(f"  C2_MASTER_KEY={master}")
    return 0


def _decode_master_key(text: str) -> bytes:
    import base64

    try:
        key = base64.b64decode(text.strip().encode("ascii"), validate=True)
    except Exception as exc:  # any decode failure is one error
        raise CryptoError("not valid base64") from exc
    if len(key) != 32:
        raise CryptoError("a master key must decode to 32 bytes")
    return key


def _encrypted_rows(stores: LocalStores) -> list[dict]:
    """Every row with a sealed column, so a rotation can migrate them all."""
    rows = [
        {
            "table": "operators",
            "id": row["id"],
            "column": "totp_secret",
            "blob": row["totp_secret"],
        }
        for row in stores.database.query_all(
            "SELECT id, totp_secret FROM operators WHERE totp_secret IS NOT NULL"
        )
    ]
    rows += [
        {
            "table": "forum_identities",
            "id": row["id"],
            "column": "secret",
            "blob": row["secret"],
        }
        for row in stores.database.query_all(
            "SELECT id, secret FROM forum_identities WHERE secret IS NOT NULL"
        )
    ]
    return rows


def _reencrypt(stores: LocalStores, rows: list[dict]) -> int:
    """Re-encrypt every sealed value under the key now primary.

    Adding a sealed column means adding it to ``_encrypted_rows``; this function
    is deliberately schema-driven rather than guessing. Only call it after
    :meth:`KeyManager.begin_dek_rotation`, so reads fall back to the old key
    and writes land under the new one.
    """
    from .crypto import reencrypt_all

    def writer_for(stores: LocalStores, row: dict):
        def write(blobs: dict) -> None:
            stores.database.execute(
                f"UPDATE {row['table']} SET {row['column']} = ? WHERE id = ?",
                (blobs[row["column"]], row["id"]),
            )

        return write

    count = 0
    for row in rows:
        if not row["blob"]:
            continue
        writer = writer_for(stores, row)
        reencrypt_all(stores.keys, (({row["column"]: row["blob"]}, writer),))
        count += 1
    return count


__all__ = [
    "AdminError",
    "LocalStores",
    "MAX_FAILED_ATTEMPTS",
    "cmd_db_finish_rotation",
    "cmd_db_init",
    "cmd_db_purge",
    "cmd_db_rollback_rotation",
    "cmd_db_rotate_dek",
    "cmd_db_rotate_master",
    "cmd_db_status",
    "cmd_operator_add",
    "cmd_operator_delete",
    "cmd_operator_disable",
    "cmd_operator_list",
    "cmd_operator_passwd",
    "cmd_operator_totp",
    "cmd_operator_totp_disable",
    "cmd_operator_totp_verify",
    "cmd_token_issue",
    "cmd_token_list",
    "cmd_token_revoke",
    "open_stores",
    "prompt_password",
    "require_master_key",
]
