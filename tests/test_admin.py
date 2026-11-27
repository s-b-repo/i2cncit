"""Tests for the local administration commands.

These operate on the database directly, so they exercise the path a running
server does not touch: key rotation with the server stopped, operator creation,
and the fact that a rotated data key still opens the secrets it protected.
"""

from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import pyotp

from i2cncit import admin
from i2cncit.config import Settings
from i2cncit.crypto import generate_master_key
from i2cncit.operators import OperatorError

_TMP = tempfile.TemporaryDirectory(prefix="i2cncit-admin-")
BASE = Path(_TMP.name)

PASSWORD = "correct-horse-battery-staple"


def tearDownModule() -> None:
    _TMP.cleanup()


def _safe_id(case: unittest.TestCase) -> str:
    """A filesystem-safe test id.

    ``id(object())`` on a temporary is reused by CPython, which silently made
    two test cases share one database file.
    """
    return re.sub(r"[^A-Za-z0-9]+", "-", case.id())


def stores(name: str, master: str | None = None):
    """A LocalStores over its own database."""
    if master:
        os.environ["C2_MASTER_KEY"] = master
    path = BASE / f"{name}.db"
    for suffix in ("", "-wal", "-shm"):
        stale = Path(str(path) + suffix)
        if stale.exists():
            stale.unlink()
    settings = Settings(
        base_dir=BASE,
        shared_dir=BASE / "shared",
        bot_file=BASE / "bots.txt",
        command_file=BASE / "commands.json",
        magnet_file=BASE / "magnet.txt",
        audit_file=BASE / "audit.log",
        scope_file=None,
        db_file=path,
        token="",
        operator="admin-test",
    )
    return admin.open_stores(settings)


class AdminBase(unittest.TestCase):
    """Base for the local admin commands.

    The ``cmd_*`` functions print their result by default, which is what an
    operator wants and what a test report does not: stdout is captured here so
    the suite stays quiet, and the few tests that assert on output opt back in.
    """

    def setUp(self) -> None:
        self.master = generate_master_key()
        self.stores = stores(self.id().replace(".", "-"), self.master)
        self._stdout = io.StringIO()
        self._saved_stdout = sys.stdout
        sys.stdout = self._stdout

    def tearDown(self) -> None:
        sys.stdout = self._saved_stdout
        self.stores.close()

    def output(self) -> str:
        """What the commands so far printed, clearing the buffer."""
        text = self._stdout.getvalue()
        self._stdout.seek(0)
        self._stdout.truncate()
        return text


class OperatorAdminTests(AdminBase):
    def test_status_on_an_empty_database(self) -> None:
        self.assertEqual(admin.cmd_db_status(self.stores), 0)

    def test_add_and_list(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", password=PASSWORD, role="admin")
        operators = self.stores.store.list_operators()
        self.assertEqual(len(operators), 1)
        self.assertEqual(operators[0].role, "admin")

    def test_a_short_password_is_refused(self) -> None:
        with self.assertRaises(OperatorError):
            admin.cmd_operator_add(self.stores, "ada", password="short")

    def test_duplicate_usernames_are_refused(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", password=PASSWORD)
        with self.assertRaises(OperatorError):
            admin.cmd_operator_add(self.stores, "ada", password=PASSWORD)

    def test_disable_and_enable(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", password=PASSWORD)
        operator = self.stores.store.get_operator("ada")
        admin.cmd_operator_disable(self.stores, "ada", enable=False)
        self.assertTrue(self.stores.store.get_operator_by_id(operator.id).disabled)
        admin.cmd_operator_disable(self.stores, "ada", enable=True)
        self.assertFalse(self.stores.store.get_operator_by_id(operator.id).disabled)

    def test_a_password_change_revokes_sessions(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", password=PASSWORD)
        operator = self.stores.store.get_operator("ada")
        self.stores.store.create_session(operator.id, kind="web")
        admin.cmd_operator_passwd(self.stores, "ada", password="another-good-password")
        self.assertEqual(self.stores.store.list_sessions(), [])
        ok, _reason, _ = self.stores.store.authenticate("ada", "another-good-password")
        self.assertTrue(ok)

    def test_delete_removes_tokens_and_sessions(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", password=PASSWORD)
        operator = self.stores.store.get_operator("ada")
        self.stores.store.issue_token(operator.id, "ci")
        admin.cmd_operator_delete(self.stores, "ada")
        self.assertEqual(self.stores.store.list_operators(), [])
        self.assertEqual(self.stores.store.list_tokens(), [])

    def test_unknown_operator_is_refused(self) -> None:

        with self.assertRaises(admin.AdminError):
            admin.cmd_operator_disable(self.stores, "ghost", enable=False)
        with self.assertRaises(admin.AdminError):
            admin.cmd_operator_passwd(self.stores, "ghost", password="whatever")


class TwoFactorAdminTests(AdminBase):
    ENROL = datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    LATER = datetime(2023, 11, 14, 22, 16, 20, tzinfo=timezone.utc)

    def _add(self, name):
        admin.cmd_operator_add(self.stores, name, PASSWORD)
        operator = self.stores.store.get_operator(name)
        secret, _uri = self.stores.store.begin_totp_enrolment(operator.id)
        return operator.id, secret

    def test_enrolment_verifies_a_code(self) -> None:
        operator_id, secret = self._add("ada")
        code = pyotp.TOTP(secret).at(self.LATER.timestamp())
        self.stores.store.confirm_totp_enrolment(operator_id, code, for_time=self.LATER)
        self.assertTrue(
            self.stores.store.get_operator_by_id(operator_id).two_factor_required
        )

    def test_removing_two_factor_allows_a_password_only_login(self) -> None:
        operator_id, secret = self._add("ada")
        self.stores.store.confirm_totp_enrolment(
            operator_id,
            pyotp.TOTP(secret).at(self.LATER.timestamp()),
            for_time=self.LATER,
        )
        self.stores.store.disable_totp(operator_id)
        ok, reason, _ = self.stores.store.authenticate("ada", PASSWORD)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_the_secret_survives_a_data_key_rotation(self) -> None:
        # The point of the two-phase rotation: the new key becomes primary and
        # the old one stays readable, so re-encrypting works and nothing is
        # lost mid-flight.
        operator_id, secret = self._add("ada")
        self.stores.store.confirm_totp_enrolment(
            operator_id,
            pyotp.TOTP(secret).at(self.LATER.timestamp()),
            for_time=self.LATER,
        )
        admin.cmd_db_rotate_dek(self.stores)
        code = pyotp.TOTP(secret).at((self.LATER.replace(minute=20)).timestamp())
        ok, reason, _ = self.stores.store.authenticate(
            "ada", PASSWORD, code, self.LATER.replace(minute=20)
        )
        self.assertTrue(ok, reason)

    def test_finish_then_rotate_again(self) -> None:
        self._add("ada")
        admin.cmd_db_rotate_dek(self.stores)
        admin.cmd_db_finish_rotation(self.stores)
        description = self.stores.keys.describe()
        self.assertFalse(description["rotating"])
        admin.cmd_db_rotate_dek(self.stores)
        admin.cmd_db_finish_rotation(self.stores)
        self.assertEqual(admin.cmd_db_status(self.stores), 0)

    def test_rollback(self) -> None:
        self._add("ada")
        admin.cmd_db_rotate_dek(self.stores)
        admin.cmd_db_rollback_rotation(self.stores)
        self.assertEqual(admin.cmd_db_status(self.stores), 0)

    def test_rotating_twice_is_refused(self) -> None:
        self._add("ada")
        admin.cmd_db_rotate_dek(self.stores)
        with self.assertRaises(admin.AdminError):
            admin.cmd_db_rotate_dek(self.stores)

    def test_rotating_without_a_master_key_is_refused(self) -> None:
        saved = os.environ.pop("C2_MASTER_KEY", None)
        try:
            bare = stores("bare", master=None)
            with self.assertRaises(admin.AdminError):
                admin.cmd_db_rotate_dek(bare)
            bare.close()
        finally:
            if saved:
                os.environ["C2_MASTER_KEY"] = saved


class TokenAdminTests(AdminBase):
    def test_a_token_is_printed_and_resolves(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", PASSWORD)
        import io
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            admin.cmd_token_issue(self.stores, "ada", "ci", days=30)
        printed = buffer.getvalue().splitlines()[0]
        # token_urlsafe uses - and _ as well as alphanumerics.
        self.assertRegex(printed, r"^[A-Za-z0-9_-]{20,}$")
        resolved = self.stores.store.resolve_token(printed)
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved[1].username, "ada")

    def test_a_token_expires_on_schedule(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", PASSWORD)
        admin.cmd_token_issue(self.stores, "ada", "ci", days=-1)
        record = self.stores.store.list_tokens()[0]
        self.assertIsNone(self.stores.store.resolve_token("anything"))
        self.assertTrue(record.expired)

    def test_a_token_can_be_revoked(self) -> None:
        admin.cmd_operator_add(self.stores, "ada", PASSWORD)
        _token, record = self.stores.store.issue_token(
            self.stores.store.get_operator("ada").id, "ci"
        )
        admin.cmd_token_revoke(self.stores, record.id)
        self.assertTrue(self.stores.store.list_tokens()[0].revoked)
        with self.assertRaises(admin.AdminError):
            admin.cmd_token_revoke(self.stores, record.id)

    def test_an_unknown_operator_cannot_get_a_token(self) -> None:
        with self.assertRaises(admin.AdminError):
            admin.cmd_token_issue(self.stores, "ghost", "ci")


class DbInitTests(unittest.TestCase):
    """``db init`` mints a key and refuses to touch an existing database."""

    def test_init_mints_a_key_and_creates_the_file(self) -> None:
        path = BASE / f"init-{_safe_id(self)}.db"
        settings = Settings(
            base_dir=BASE,
            shared_dir=BASE / "s",
            bot_file=BASE / "b",
            command_file=BASE / "c",
            magnet_file=BASE / "m",
            audit_file=None,
            scope_file=None,
            db_file=path,
            token="",
            operator="t",
        )
        buffer, saved = io.StringIO(), sys.stdout
        sys.stdout = buffer
        try:
            self.assertEqual(admin.cmd_db_init(settings), 0)
            output = buffer.getvalue()
        finally:
            sys.stdout = saved
        self.assertIn("created", output)
        self.assertTrue(path.exists())
        # The minted key is the only line a caller can copy.
        match = re.search(r"^  ([A-Za-z0-9+/]+=*)$", output, re.M)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(len(match.group(1)), 40)

    def test_init_refuses_to_overwrite(self) -> None:
        path = BASE / f"init-{_safe_id(self)}.db"
        path.write_bytes(b"not a database at all")
        settings = Settings(
            base_dir=BASE,
            shared_dir=BASE / "s",
            bot_file=BASE / "b",
            command_file=BASE / "c",
            magnet_file=BASE / "m",
            audit_file=None,
            scope_file=None,
            db_file=path,
            token="",
            operator="t",
        )
        with self.assertRaises(admin.AdminError):
            admin.cmd_db_init(settings)

    def test_init_does_not_leak_the_key_into_the_environment(self) -> None:
        saved = os.environ.get("C2_MASTER_KEY")
        path = BASE / f"init-{_safe_id(self)}.db"
        settings = Settings(
            base_dir=BASE,
            shared_dir=BASE / "s",
            bot_file=BASE / "b",
            command_file=BASE / "c",
            magnet_file=BASE / "m",
            audit_file=None,
            scope_file=None,
            db_file=path,
            token="",
            operator="t",
        )
        buffer, saved_stdout = io.StringIO(), sys.stdout
        sys.stdout = buffer
        try:
            admin.cmd_db_init(settings)
            import re as _re

            minted = _re.search(
                r"^  ([A-Za-z0-9+/]+=*)$", buffer.getvalue(), _re.M
            ).group(1)
        finally:
            sys.stdout = saved_stdout
        self.assertNotEqual(os.environ.get("C2_MASTER_KEY"), minted)
        if saved is not None:
            os.environ["C2_MASTER_KEY"] = saved


class ParserTests(unittest.TestCase):
    """Every documented command must actually parse."""

    def test_documented_subcommands_exist(self) -> None:
        from i2cncit.cli import build_parser

        parser = build_parser()
        for argv in (
            ["operator", "add", "you"],
            ["operator", "list"],
            ["operator", "disable", "you"],
            ["operator", "enable", "you"],
            ["operator", "passwd", "you"],
            ["operator", "totp", "you"],
            ["operator", "totp-verify", "you", "123456"],
            ["operator", "totp-disable", "you"],
            ["token", "issue", "you", "ci"],
            ["token", "issue", "you", "ci", "--days", "30"],
            ["token", "list"],
            ["token", "revoke", "7"],
            ["db", "status"],
            ["db", "init"],
            ["db", "rotate-master"],
            ["db", "rotate-dek"],
            ["db", "finish-rotation"],
            ["db", "rollback-rotation"],
            ["db", "purge"],
        ):
            with self.subTest(argv=argv):
                args = parser.parse_args(argv)
                self.assertEqual(args.command, argv[0])

    def test_a_local_command_needs_no_server(self) -> None:
        # The point of these: they open the database directly.
        from i2cncit.cli import run_cli

        master = generate_master_key()
        path = BASE / f"noserver-{_safe_id(self)}.db"
        os.environ.update({"C2_MASTER_KEY": master, "C2_DB": str(path), "C2_TOKEN": ""})
        buffer, saved = io.StringIO(), sys.stdout
        sys.stdout = buffer
        try:
            self.assertEqual(run_cli(["db", "status"]), 0)
        finally:
            sys.stdout = saved


if __name__ == "__main__":
    unittest.main()


class SecretInputTests(unittest.TestCase):
    """A secret must never reach argv, and the ways in must be unambiguous."""

    def build(self, name):
        return Settings(
            base_dir=BASE,
            shared_dir=BASE / "s",
            bot_file=BASE / "b",
            command_file=BASE / "c",
            magnet_file=BASE / "m",
            audit_file=None,
            scope_file=None,
            db_file=BASE / f"{name}.db",
            token="",
            operator="t",
        )

    def _args(self, **kw):
        import argparse

        defaults = {
            "password_stdin": False,
            "password_file": "",
            "key_stdin": False,
            "key_file": "",
        }
        defaults.update(kw)
        return argparse.Namespace(**defaults)

    def test_password_from_a_file(self) -> None:
        path = BASE / "pw-input.txt"
        path.write_text("correct-horse-battery-staple\n", encoding="utf-8")
        self.assertEqual(
            admin.resolve_password(self._args(password_file=str(path))),
            "correct-horse-battery-staple",
        )

    def test_password_from_stdin(self) -> None:
        import io

        buffer, saved = io.StringIO("another-good-password\n"), sys.stdin
        sys.stdin = buffer
        try:
            self.assertEqual(
                admin.resolve_password(self._args(password_stdin=True)),
                "another-good-password",
            )
        finally:
            sys.stdin = saved

    def test_both_password_sources_are_refused(self) -> None:
        path = BASE / "pw-input.txt"
        path.write_text("whatever\n", encoding="utf-8")
        with self.assertRaises(admin.AdminError):
            admin.resolve_password(
                self._args(password_stdin=True, password_file=str(path))
            )

    def test_password_stdin_on_a_terminal_is_refused_not_blocked(self) -> None:
        # Without this, `--password-stdin` in a terminal waits forever with no
        # indication that nothing will arrive.
        buffer, saved = io.StringIO(), sys.stdin
        sys.stdin = buffer
        buffer.isatty = lambda: True  # type: ignore[method-assign]
        try:
            with self.assertRaises(admin.AdminError):
                admin.resolve_password(self._args(password_stdin=True))
        finally:
            sys.stdin = saved

    def test_both_key_sources_are_refused(self) -> None:
        path = BASE / "key-input.txt"
        path.write_text("k\n", encoding="utf-8")
        with self.assertRaises(admin.AdminError):
            admin.resolve_key(self._args(key_stdin=True, key_file=str(path)))

    def test_key_from_a_file(self) -> None:
        path = BASE / "key-input.txt"
        path.write_text(generate_master_key() + "\n", encoding="utf-8")
        self.assertEqual(
            admin.resolve_key(self._args(key_file=str(path))), path.read_text().strip()
        )

    def test_no_source_generates(self) -> None:
        self.assertEqual(admin.resolve_key(self._args()), "")

    def test_an_empty_file_is_refused(self) -> None:
        path = BASE / "empty-input.txt"
        path.write_text("\n", encoding="utf-8")
        with self.assertRaises(admin.AdminError):
            admin.read_secret_file(str(path), "password")

    def test_a_missing_file_is_refused(self) -> None:
        with self.assertRaises(admin.AdminError):
            admin.read_secret_file(str(BASE / "absent.txt"), "password")

    def test_trailing_newlines_are_stripped(self) -> None:
        path = BASE / "pw-crlf.txt"
        path.write_text("correct-horse-battery-staple\r\n", encoding="utf-8")
        self.assertEqual(
            admin.read_secret_file(str(path), "password"),
            "correct-horse-battery-staple",
        )

    def test_no_command_line_option_carries_a_secret(self) -> None:
        # The defect this class guards against: a password or a master key on
        # argv is readable from /proc/<pid>/cmdline and from shell history, so
        # no option may accept the secret itself.
        from i2cncit.cli import build_parser

        forbidden = {"password", "key", "secret"}
        parser = build_parser()
        for argv in (
            ["operator", "add", "you"],
            ["operator", "passwd", "you"],
            ["db", "rotate-master"],
        ):
            for option in parser.parse_args(argv).__dict__:
                self.assertNotIn(
                    option,
                    forbidden,
                    f"{argv[0]} {argv[1]}: --{option} takes a secret on argv",
                )
