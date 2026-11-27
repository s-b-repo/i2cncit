"""Tests for settings loading and validation.

The environment is controlled around each case so nothing leaks between them.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from i2cncit.config import Settings
from i2cncit.errors import ConfigError

_BASE_TMP = tempfile.TemporaryDirectory(prefix="BASE-")
BASE = Path(_BASE_TMP.name)


def tearDownModule():
    _BASE_TMP.cleanup()



class Environment(unittest.TestCase):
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


class SettingsTests(Environment):
    def test_defaults_are_local_only_and_audited(self) -> None:
        self.set()
        settings = Settings.from_env(base_dir=BASE)
        self.assertEqual(settings.host, "127.0.0.1")
        self.assertEqual(settings.port, 8080)
        self.assertFalse(settings.auth_enabled)
        self.assertTrue(settings.scope_required)
        self.assertFalse(settings.allow_private_targets)
        self.assertEqual(settings.allowed_ports, frozenset({80, 8080}))

    def test_database_defaults_and_override(self) -> None:
        self.set()
        settings = Settings.from_env(base_dir=BASE)
        self.assertTrue(settings.db_enabled)
        self.assertEqual(settings.db_file.name, "i2cncit.db")
        self.set(C2_DB="ops.db", C2_DB_ENABLED="0", C2_DB_REQUIRED="1")
        settings = Settings.from_env(base_dir=BASE)
        self.assertEqual(settings.db_file.name, "ops.db")
        self.assertFalse(settings.db_enabled)
        self.assertTrue(settings.db_required)

    def test_token_read_from_file_when_not_in_environment(self) -> None:
        token_file = Path(tempfile.mkdtemp()) / "token"
        token_file.write_text("  secret-token  \n", encoding="utf-8")
        self.set(C2_TOKEN_FILE=str(token_file))
        settings = Settings.from_env(base_dir=BASE)
        self.assertEqual(settings.token, "secret-token")
        self.assertTrue(settings.auth_enabled)

    def test_missing_token_file_is_an_error_not_a_silent_skip(self) -> None:
        self.set(C2_TOKEN_FILE="/tmp/i2cncit-definitely-absent")
        with self.assertRaises(ConfigError):
            Settings.from_env(base_dir=BASE)

    def test_summary_never_contains_the_token(self) -> None:
        self.set(C2_TOKEN="super-secret")
        summary = Settings.from_env(base_dir=BASE).summary()
        self.assertNotIn("super-secret", str(summary))
        self.assertEqual(summary["auth"], "token")

    def test_invalid_numbers_are_rejected(self) -> None:
        for env in (
            {"C2_PORT": "not-a-number"},
            {"C2_PORT": "70000"},
            {"C2_HTTP_TIMEOUT": "-1"},
            {"C2_BOT_WORKERS": "0"},
            {"C2_CMD_MAX_LEN": "0"},
            {"C2_SESSION_TTL_MINUTES": "0"},
        ):
            self.set(**env)
            with self.subTest(env=env), self.assertRaises(ConfigError):
                Settings.from_env(base_dir=BASE)

    def test_invalid_ports_in_allowlist_are_rejected(self) -> None:
        self.set(C2_ALLOWED_PORTS="80,99999")
        with self.assertRaises(ConfigError):
            Settings.from_env(base_dir=BASE)

    def test_tls_requires_both_materials(self) -> None:
        self.set(C2_TLS_CERT="/tmp/cert.pem")
        with self.assertRaises(ConfigError):
            Settings.from_env(base_dir=BASE)
        self.set(C2_TLS_CERT="/tmp/cert.pem", C2_TLS_KEY="/tmp/key.pem")
        self.assertTrue(Settings.from_env(base_dir=BASE).tls_enabled)

    def test_audit_can_be_disabled_explicitly(self) -> None:
        self.set(C2_AUDIT_ENABLED="0")
        self.assertIsNone(Settings.from_env(base_dir=BASE).audit_file)


if __name__ == "__main__":
    unittest.main()
