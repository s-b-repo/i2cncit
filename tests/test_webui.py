"""Tests for the browser dashboard.

The dashboard now has two sign-in paths and these cover both: the shared token,
and an operator account with a TOTP second factor. The cases that matter are the
ones a browser actually exercises — that a session proves itself, that a write
from a session needs the CSRF token, and that the token never reaches the page.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import pyotp

from i2cncit import auth as auth_mod
from i2cncit.app import create_app
from i2cncit.config import Settings
from i2cncit.crypto import generate_master_key

logging.getLogger("i2cncit").setLevel(logging.CRITICAL)
logging.getLogger("werkzeug").setLevel(logging.CRITICAL)

TOKEN = "webui-test-token"
MASTER = generate_master_key()
_ROOT_TMP = tempfile.TemporaryDirectory(prefix="ROOT-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


# The key manager reads the master key from the environment when the app is
# built, so it has to be set before create_app() runs.
os.environ["C2_MASTER_KEY"] = MASTER

SCOPE = {
    "engagement": {"id": "PT-UI-1", "client": "TestCo", "authorized_by": "qa"},
    "targets": ["10.0.0.5", "lab-pc_0a1b2c3d4e"],
    "ranges": ["10.0.0.0/24"],
}

PASSWORD = "correct-horse-battery-staple"


_CASE = {"n": 0}


def build(**overrides):
    """Build an app with its own database, scope file and audit log.

    The directory must be unique per call: ``id(object())`` on a temporary is
    reused by CPython, which silently made every case share one database.
    """
    _CASE["n"] += 1
    base = ROOT / f"case-{_CASE['n']:04d}"
    base.mkdir(parents=True, exist_ok=True)
    (base / "shared_bots").mkdir(exist_ok=True)
    (base / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")
    (base / "bots.txt").touch()
    (base / "commands.json").write_text("{}", encoding="utf-8")

    kwargs = {
        "base_dir": base,
        "shared_dir": base / "shared_bots",
        "bot_file": base / "bots.txt",
        "command_file": base / "commands.json",
        "magnet_file": base / "magnet_links.txt",
        "audit_file": base / "audit.log",
        "scope_file": base / "scope.json",
        "db_file": base / "unit.db",
        "token": TOKEN,
        "operator": "webui-test",
        "session_ttl_minutes": 60,
    }
    kwargs.update(overrides)
    settings = Settings(**kwargs)
    app, services = create_app(settings, init_state=False)
    app.secret_key = b"unit-test-secret"
    app.testing = True
    app.config["MASTER_KEY"] = MASTER
    return app, services, base


def sign_in_token(client, token: str = TOKEN) -> str:
    """Sign in with the shared token; returns the Set-Cookie header."""
    return client.post(
        "/ui/login", data={"token": token}, follow_redirects=False
    ).headers.get("Set-Cookie", "")


def csrf_from(client) -> str:
    html = client.get("/ui/").data.decode()
    marker = 'name="csrf-token" content="'
    start = html.index(marker) + len(marker)
    return html[start : html.index('"', start)]


class WebUiBase(unittest.TestCase):
    def setUp(self) -> None:
        self.app, self.services, self.base = build()
        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.0.0.5"
        from i2cncit.webui import LOGIN_LIMIT

        LOGIN_LIMIT.reset()

    def tearDown(self) -> None:
        self.services.close()


class SharedTokenLoginTests(WebUiBase):
    def test_dashboard_redirects_to_login_when_not_signed_in(self) -> None:
        response = self.client.get("/ui/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/ui/login", response.headers["Location"])

    def test_login_page_is_returned_without_a_session(self) -> None:
        response = self.client.get("/ui/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Access token", response.data)

    def test_head_on_the_login_page_is_not_a_failed_login(self) -> None:
        # The route used to treat every non-GET method as a form POST, so a
        # HEAD (probe, prefetch, link checker) answered 401 after "failing" an
        # empty form, and the login attempt counter moved.
        response = self.client.head("/ui/login")
        self.assertEqual(response.status_code, 200)

    def test_wrong_token_is_rejected_without_a_session(self) -> None:
        response = self.client.post("/ui/login", data={"token": "nope"})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("i2cncit_ui", response.headers.get("Set-Cookie", ""))

    def test_valid_token_establishes_a_session(self) -> None:
        cookie = sign_in_token(self.client)
        self.assertIn("i2cncit_ui", cookie)
        self.assertEqual(self.client.get("/ui/").status_code, 200)

    def test_session_cookie_flags_are_set(self) -> None:
        cookie = sign_in_token(self.client)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_logout_closes_the_session(self) -> None:
        sign_in_token(self.client)
        self.client.get("/ui/logout")
        self.assertEqual(
            self.client.get("/ui/", follow_redirects=False).status_code, 302
        )

    def test_login_is_rate_limited(self) -> None:
        for _ in range(6):
            response = self.client.post("/ui/login", data={"token": "nope"})
        self.assertEqual(response.status_code, 429)
        self.assertIn(b"Too many attempts", response.data)


class DashboardApiTests(WebUiBase):
    """A session proves itself to the same API the CLI uses."""

    def setUp(self) -> None:
        super().setUp()
        sign_in_token(self.client)

    def test_session_allows_reads_of_the_json_api(self) -> None:
        for path in ("/bots", "/check", "/scope", "/queue", "/audit"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_session_requires_csrf_for_writes(self) -> None:
        # A browser attaches the cookie automatically, so a session must also
        # carry its CSRF token for anything that changes state.
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
        )
        self.assertEqual(response.status_code, 403)

    def test_session_with_csrf_can_write(self) -> None:
        csrf = csrf_from(self.client)
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.client.get("/getcmd/lab-pc_0a1b2c3d4e").get_json()["cmd"], "whoami"
        )

    def test_forged_csrf_is_rejected(self) -> None:
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
            headers={"X-CSRF-Token": "not-the-session-token"},
        )
        self.assertEqual(response.status_code, 403)

    def test_session_writes_are_audited(self) -> None:
        csrf = csrf_from(self.client)
        self.client.post(
            "/runall", json={"cmd": "ipconfig"}, headers={"X-CSRF-Token": csrf}
        )
        actions = {r["action"] for r in self.client.get("/audit").get_json()["records"]}
        self.assertIn("runall", actions)

    def test_scope_still_applies_to_session_writes(self) -> None:
        csrf = csrf_from(self.client)
        response = self.client.post(
            "/sendcmd",
            json={"botid": "evil_host", "cmd": "x"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 403)

    def test_revoking_the_session_closes_it(self) -> None:
        # A signed cookie would live until it expired; a database session can be
        # revoked the moment the operator wants it gone.
        self.client.get("/ui/logout")
        response = self.client.get("/bots")
        self.assertEqual(response.status_code, 401)

    def test_a_replayed_cookie_is_useless_once_signed_out(self) -> None:
        # The scenario a signed cookie loses and a database session wins: an
        # operator copies the cookie, the real one signs out, and the copy
        # keeps working until it expires. Here it stops working immediately.
        stolen = sign_in_token(self.client).split(";")[0]
        self.client.get("/ui/logout")
        replay = self.app.test_client()
        replay.set_cookie(
            auth_mod.SESSION_COOKIE_NAME,
            stolen.split("=", 1)[1],
            domain="localhost",
            path="/",
        )
        self.assertEqual(replay.get("/bots").status_code, 401)
        self.assertEqual(replay.post("/runall", json={"cmd": "x"}).status_code, 401)


class OperatorLoginTests(WebUiBase):
    """Operator accounts with a TOTP second factor."""

    def setUp(self) -> None:
        super().setUp()
        self.store = self.services.store
        self.store.create_operator("ada", PASSWORD, role="admin")
        self.store.create_operator("bob", PASSWORD + "-bob", role="operator")

    def _post(self, path, **data):
        return self.client.post(path, data=data, follow_redirects=False)

    def test_operator_page_offers_username_and_password(self) -> None:
        response = self.client.get("/ui/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Operator", response.data)
        self.assertIn(b"Password", response.data)
        self.assertNotIn(TOKEN.encode(), response.data)

    def test_wrong_password_is_rejected(self) -> None:
        response = self._post("/ui/login", username="ada", password="wrong")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("i2cncit_ui", response.headers.get("Set-Cookie", ""))

    def test_unknown_user_is_rejected(self) -> None:
        self.assertEqual(
            self._post("/ui/login", username="nobody", password=PASSWORD).status_code,
            401,
        )

    def test_correct_credentials_sign_in(self) -> None:
        response = self._post("/ui/login", username="ada", password=PASSWORD)
        self.assertEqual(response.status_code, 302)
        self.assertIn("i2cncit_ui", response.headers.get("Set-Cookie", ""))

    def test_operator_can_use_the_api_once_signed_in(self) -> None:
        self._post("/ui/login", username="ada", password=PASSWORD)
        self.assertEqual(self.client.get("/bots").status_code, 200)
        self.assertEqual(self.client.get("/check").get_json()["bots_total"], 0)

    def test_disabled_account_is_refused(self) -> None:
        operator = self.store.get_operator("ada")
        self.store.set_disabled(operator.id, True)
        response = self._post("/ui/login", username="ada", password=PASSWORD)
        self.assertEqual(response.status_code, 401)

    def test_short_password_is_refused_at_creation(self) -> None:
        from i2cncit.operators import OperatorError

        with self.assertRaises(OperatorError):
            self.store.create_operator("carol", "short")


class TotpTests(WebUiBase):
    """The second factor, end to end.

    The clock is pinned through the store's ``_now``, because a web-level code
    has to match real time and a test must not sleep for a 30-second boundary.
    """

    ENROL = datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)
    LATER = datetime(2023, 11, 14, 22, 16, 20, tzinfo=timezone.utc)

    def setUp(self) -> None:
        super().setUp()
        self.store = self.services.store
        self.operator_id = self.store.create_operator("ada", PASSWORD, role="admin")
        self.secret, _uri = self.store.begin_totp_enrolment(self.operator_id)
        self.store.confirm_totp_enrolment(
            self.operator_id, self.code(self.ENROL), for_time=self.ENROL
        )
        self.assertTrue(self.store.get_operator("ada").two_factor_required)
        self._pin(self.LATER)

    def _pin(self, at: datetime) -> None:
        """Make the store treat ``at`` as now."""
        self.store._now = lambda: at

    def code(self, at: datetime) -> str:
        return pyotp.TOTP(self.secret).at(at.timestamp())

    def test_password_alone_does_not_sign_in(self) -> None:
        response = self.client.post(
            "/ui/login",
            data={"username": "ada", "password": PASSWORD},
            follow_redirects=False,
        )
        self.assertIn(b"Authenticator", response.data)
        self.assertNotIn(b"dashboard", response.data.lower())

    def test_the_pending_session_cannot_even_read(self) -> None:
        self.client.post("/ui/login", data={"username": "ada", "password": PASSWORD})
        for path in ("/bots", "/check", "/queue", "/audit"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 401)

    def test_correct_code_completes_the_login(self) -> None:
        self.client.post("/ui/login", data={"username": "ada", "password": PASSWORD})
        response = self.client.post(
            "/ui/login/totp",
            data={"code": self.code(self.LATER)},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn("/ui/", response.headers.get("Location", ""))
        self.assertEqual(self.client.get("/bots").status_code, 200)

    def test_wrong_code_is_refused_and_the_session_dies(self) -> None:
        self.client.post("/ui/login", data={"username": "ada", "password": PASSWORD})
        response = self.client.post(
            "/ui/login/totp", data={"code": "000000"}, follow_redirects=False
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.client.get("/bots").status_code, 401)

    def test_the_code_cannot_be_forged_from_the_client(self) -> None:
        # The operator comes from the session row, never the form.
        self.client.post("/ui/login", data={"username": "ada", "password": PASSWORD})
        self.client.post(
            "/ui/login/totp",
            data={"code": self.code(self.LATER), "username": "bob"},
        )
        sessions = self.store.list_sessions()
        self.assertTrue(all(s.operator_id == self.operator_id for s in sessions))

    def test_a_replayed_code_is_refused(self) -> None:
        # A real TOTP accepts its code for as long as the window is open, which
        # makes each code a bearer credential for 30+ seconds.
        self.client.post("/ui/login", data={"username": "ada", "password": PASSWORD})
        code = self.code(self.LATER)
        first = self.client.post(
            "/ui/login/totp", data={"code": code}, follow_redirects=False
        )
        self.assertEqual(first.status_code, 302)
        self.client.get("/ui/logout")
        self.client.post("/ui/login", data={"username": "ada", "password": PASSWORD})
        replay = self.client.post(
            "/ui/login/totp", data={"code": code}, follow_redirects=False
        )
        self.assertEqual(replay.status_code, 401)


class ApiTokenTests(WebUiBase):
    """Per-operator API tokens, alongside the shared token."""

    def test_shared_token_still_works(self) -> None:
        response = self.client.get(
            "/bots", headers={"Authorization": f"Bearer {TOKEN}"}
        )
        self.assertEqual(response.status_code, 200)

    def test_issued_token_grants_access(self) -> None:
        store = self.services.store
        operator_id = store.create_operator("ada", PASSWORD, role="operator")
        token, record = store.issue_token(operator_id, "ci-runner", days=30)
        self.assertTrue(token.startswith(record.prefix))
        response = self.client.get(
            "/bots", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(response.status_code, 200)

    def test_issued_token_writes_need_no_csrf(self) -> None:
        store = self.services.store
        operator_id = store.create_operator("ada", PASSWORD, role="operator")
        token, _ = store.issue_token(operator_id, "ci")
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 200)

    def test_token_is_not_stored_in_the_clear(self) -> None:
        store = self.services.store
        operator_id = store.create_operator("ada", PASSWORD, role="operator")
        token, record = store.issue_token(operator_id, "ci")
        row = self.services.database.query_one(
            "SELECT token_hash FROM api_tokens WHERE id = ?", (record.id,)
        )
        self.assertNotIn(token, row["token_hash"])
        resolved = store.resolve_token(token)
        self.assertIsNotNone(resolved)

    def test_revoked_token_stops_working(self) -> None:
        store = self.services.store
        operator_id = store.create_operator("ada", PASSWORD, role="operator")
        token, record = store.issue_token(operator_id, "ci")
        self.assertTrue(store.revoke_token(record.id))
        response = self.client.get(
            "/bots", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_expired_token_is_refused(self) -> None:
        store = self.services.store
        operator_id = store.create_operator("ada", PASSWORD, role="operator")
        token, _record = store.issue_token(operator_id, "ci", days=-1)
        response = self.client.get(
            "/bots", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_disabled_operators_token_is_refused(self) -> None:
        store = self.services.store
        operator_id = store.create_operator("ada", PASSWORD, role="operator")
        token, _ = store.issue_token(operator_id, "ci")
        store.set_disabled(operator_id, True)
        response = self.client.get(
            "/bots", headers={"Authorization": f"Bearer {token}"}
        )
        self.assertEqual(response.status_code, 401)

    def test_repeated_failed_logins_lock_the_account(self) -> None:
        store = self.services.store
        store.create_operator("ada", PASSWORD, role="operator")
        for _ in range(6):
            self.client.post("/ui/login", data={"username": "ada", "password": "wrong"})
        operator = self.services.store.get_operator("ada")
        self.assertGreaterEqual(operator.failed_attempts, 5)
        self.assertIsNotNone(operator.locked_until)
        response = self.client.post(
            "/ui/login", data={"username": "ada", "password": PASSWORD}
        )
        # The shared login limiter may also have tripped by now; either way the
        # correct password must not produce a session.
        self.assertIn(response.status_code, (401, 429))
        self.assertNotIn("i2cncit_ui", response.headers.get("Set-Cookie", ""))


class HeadersAndLeakageTests(WebUiBase):
    def test_ui_responses_carry_a_strict_csp(self) -> None:
        sign_in_token(self.client)
        policy = self.client.get("/ui/app.css").headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("script-src 'self'", policy)
        self.assertIn("connect-src 'self'", policy)

    def test_api_responses_keep_the_api_csp(self) -> None:
        response = self.client.get("/")
        self.assertEqual(
            response.headers["Content-Security-Policy"], "default-src 'none'"
        )

    def test_token_is_never_written_to_the_audit_trail(self) -> None:
        sign_in_token(self.client)
        self.client.get("/bots")
        log = self.base / "audit.log"
        if log.exists():
            self.assertNotIn(TOKEN, log.read_text(encoding="utf-8"))

    def test_dashboard_works_when_no_credentials_are_configured(self) -> None:
        # "Auth off" means no token AND no accounts: with a database in play an
        # empty shared token must not open the API.
        app, services, _base = build(token="", db_enabled=False)
        client = app.test_client()
        response = client.post("/ui/login", data={"token": ""}, follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.get("/ui/").status_code, 200)
        self.assertEqual(client.get("/bots").status_code, 200)
        services.close()

    def test_assets_are_served(self) -> None:
        css = self.client.get("/ui/app.css")
        js = self.client.get("/ui/app.js")
        self.assertEqual(css.status_code, 200)
        self.assertEqual(js.status_code, 200)
        self.assertIn(b"csrf", js.data)


if __name__ == "__main__":
    unittest.main()


class NoTokenButAccountsTests(WebUiBase):
    """The hole that makes an unauthenticated C2 out of an account database."""

    def setUp(self) -> None:
        super().setUp()
        self.store = self.services.store
        self.store.create_operator("ada", "correct-horse-battery-staple", "admin")

    def build_no_token(self):
        app, services, _base = build(token="")
        client = app.test_client()
        services.store.create_operator("ada", "correct-horse-battery-staple", "admin")
        return app, services, client

    def test_an_empty_shared_token_does_not_open_the_api(self) -> None:
        _app, services, client = self.build_no_token()
        try:
            for path in ("/bots", "/check", "/audit", "/scope", "/queue"):
                with self.subTest(path=path):
                    self.assertEqual(client.get(path).status_code, 401)
            self.assertEqual(
                client.post(
                    "/sendcmd", json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "x"}
                ).status_code,
                401,
            )
            self.assertEqual(client.get("/").status_code, 200)
        finally:
            services.close()

    def test_an_account_can_still_sign_in(self) -> None:
        _app, services, client = self.build_no_token()
        try:
            response = client.post(
                "/ui/login",
                data={"username": "ada", "password": "correct-horse-battery-staple"},
            )
            self.assertEqual(response.status_code, 302)
            self.assertEqual(client.get("/bots").status_code, 200)
        finally:
            services.close()

    def test_an_api_token_still_works(self) -> None:
        _app, services, client = self.build_no_token()
        try:
            operator = services.store.get_operator("ada")
            token, _record = services.store.issue_token(operator.id, "ci")
            self.assertEqual(
                client.get(
                    "/bots", headers={"Authorization": f"Bearer {token}"}
                ).status_code,
                200,
            )
        finally:
            services.close()
