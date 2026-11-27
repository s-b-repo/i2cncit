"""Tests for the browser dashboard.

These drive the real Flask app, so they cover the parts that matter: how a
session is established, what a session-authenticated request must carry, that
the token never reaches the page or the logs, and that the dashboard ends up
on the same authenticated, scope-checked API as everything else.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from i2cncit.app import create_app
from i2cncit.config import Settings

TOKEN = "webui-test-token"
ROOT = Path(tempfile.mkdtemp(prefix="i2cncit-webui-"))

SCOPE = {
    "engagement": {"id": "PT-UI-1", "client": "TestCo", "authorized_by": "qa"},
    "targets": ["10.0.0.5", "lab-pc_0a1b2c3d4e"],
    "ranges": ["10.0.0.0/24"],
}


def build():
    base = ROOT / f"case-{id(object())}"
    base.mkdir(parents=True, exist_ok=True)
    (base / "shared_bots").mkdir(exist_ok=True)
    (base / "scope.json").write_text(json.dumps(SCOPE), encoding="utf-8")
    (base / "bots.txt").touch()
    (base / "commands.json").write_text("{}", encoding="utf-8")
    settings = Settings(
        base_dir=base,
        shared_dir=base / "shared_bots",
        bot_file=base / "bots.txt",
        command_file=base / "commands.json",
        magnet_file=base / "magnet_links.txt",
        audit_file=base / "audit.log",
        scope_file=base / "scope.json",
        token=TOKEN,
        operator="webui-test",
    )
    app, services = create_app(settings, init_state=False)
    app.secret_key = b"unit-test-secret"
    app.testing = True
    return app, services, base


class WebUiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app, self.services, self.base = build()
        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.0.0.5"
        # The login limiter is process-wide state; without a reset the first
        # few cases exhaust it for every later one.
        from i2cncit.webui import LOGIN_LIMIT

        LOGIN_LIMIT.reset()

    def tearDown(self) -> None:
        self.services.close()

    def login(self, token: str = TOKEN) -> str:
        """Sign in and return the raw Set-Cookie header."""
        response = self.client.post(
            "/ui/login", data={"token": token}, follow_redirects=False
        )
        self.assertEqual(response.status_code, 302)
        return response.headers.get("Set-Cookie", "")

    # -- routing ---------------------------------------------------------

    def test_dashboard_is_served_on_the_existing_port_and_prefix(self) -> None:
        routes = {str(rule) for rule in self.app.url_map.iter_rules()}
        self.assertIn("/ui/", routes)
        self.assertIn("/ui/login", routes)
        self.assertIn("/ui/app.css", routes)
        self.assertIn("/ui/app.js", routes)
        # No separate listener was added.
        self.assertNotIn("/ui/serve", routes)

    def test_dashboard_redirects_to_login_when_not_signed_in(self) -> None:
        response = self.client.get("/ui/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/ui/login", response.headers["Location"])

    def test_login_page_is_returned_without_a_session(self) -> None:
        response = self.client.get("/ui/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Access token", response.data)

    def test_assets_are_served(self) -> None:
        css = self.client.get("/ui/app.css")
        js = self.client.get("/ui/app.js")
        self.assertEqual(css.status_code, 200)
        self.assertEqual(js.status_code, 200)
        self.assertIn(b"text/css", css.content_type.encode())
        self.assertIn(b"javascript", js.content_type.encode())
        self.assertIn(b"csrf", js.data)

    # -- login -----------------------------------------------------------

    def test_wrong_token_is_rejected_without_a_session(self) -> None:
        response = self.client.post("/ui/login", data={"token": "nope"})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("i2cncit_ui", response.headers.get("Set-Cookie", ""))

    def test_empty_token_is_rejected(self) -> None:
        response = self.client.post("/ui/login", data={"token": ""})
        self.assertEqual(response.status_code, 401)

    def test_valid_token_establishes_a_session(self) -> None:
        cookie = self.login()
        self.assertIn("i2cncit_ui", cookie)
        response = self.client.get("/ui/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"i2cncit", response.data)
        self.assertNotIn(TOKEN.encode(), response.data)

    def test_signed_in_page_carries_a_csrf_token(self) -> None:
        self.login()
        html = self.client.get("/ui/").data.decode()
        self.assertIn('name="csrf-token"', html)
        self.assertNotIn(TOKEN, html)

    def test_logout_clears_the_session(self) -> None:
        self.login()
        self.assertEqual(self.client.get("/ui/").status_code, 200)
        self.client.get("/ui/logout")
        response = self.client.get("/ui/")
        self.assertEqual(response.status_code, 302)

    def test_login_is_rate_limited(self) -> None:
        for _ in range(6):
            response = self.client.post("/ui/login", data={"token": "nope"})
        self.assertEqual(response.status_code, 429)
        self.assertIn(b"Too many attempts", response.data)

    # -- session-authenticated API --------------------------------------

    def test_session_allows_reads_of_the_json_api(self) -> None:
        self.login()
        for path in ("/bots", "/check", "/scope", "/queue", "/audit"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)

    def test_session_requires_csrf_for_writes(self) -> None:
        self.login()
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            self.client.get("/audit").get_json()["records"], []
        )

    def test_session_with_csrf_can_write(self) -> None:
        self.login()
        csrf = self._csrf()
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.client.get("/getcmd/lab-pc_0a1b2c3d4e").get_json()["cmd"], "whoami"
        )

    def test_session_writes_are_audited(self) -> None:
        self.login()
        csrf = self._csrf()
        self.client.post(
            "/runall", json={"cmd": "ipconfig"}, headers={"X-CSRF-Token": csrf}
        )
        actions = {
            r["action"] for r in self.client.get("/audit").get_json()["records"]
        }
        self.assertIn("runall", actions)

    def test_session_writes_respect_scope(self) -> None:
        self.login()
        csrf = self._csrf()
        response = self.client.post(
            "/sendcmd",
            json={"botid": "evil_host", "cmd": "x"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 403)
        denied = [
            r for r in self.client.get("/audit").get_json()["records"]
            if r.get("scope_allowed") is False
        ]
        self.assertTrue(denied)

    def test_forged_csrf_is_rejected(self) -> None:
        self.login()
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami"},
            headers={"X-CSRF-Token": "not-the-session-token"},
        )
        self.assertEqual(response.status_code, 401)

    def test_session_without_a_cookie_is_rejected(self) -> None:
        # Every request from a fresh client must present the token.
        response = self.client.get("/bots")
        self.assertEqual(response.status_code, 401)

    # -- headers / leakage ----------------------------------------------

    def test_ui_responses_carry_a_strict_csp(self) -> None:
        self.login()
        response = self.client.get("/ui/app.css")
        policy = response.headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("script-src 'self'", policy)
        self.assertIn("connect-src 'self'", policy)

    def test_api_responses_keep_the_api_csp(self) -> None:
        response = self.client.get("/")
        self.assertEqual(
            response.headers["Content-Security-Policy"], "default-src 'none'"
        )

    def test_token_is_never_written_to_the_audit_trail(self) -> None:
        self.login()
        self.login()
        self.client.get("/ui/")
        log = (self.base / "audit.log")
        if log.exists():
            self.assertNotIn(TOKEN, log.read_text(encoding="utf-8"))

    def test_session_cookie_flags_are_set(self) -> None:
        cookie = self.login()
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_dashboard_works_when_no_token_is_configured(self) -> None:
        settings = Settings(
            base_dir=self.base,
            shared_dir=self.base / "shared_bots",
            bot_file=self.base / "bots.txt",
            command_file=self.base / "commands.json",
            magnet_file=self.base / "magnet_links.txt",
            audit_file=self.base / "audit.log",
            scope_file=self.base / "scope.json",
            token="",
        )
        app, services = create_app(settings, init_state=False)
        app.secret_key = b"unit-test-secret"
        app.testing = True
        client = app.test_client()
        response = client.post("/ui/login", data={"token": ""}, follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.get("/ui/").status_code, 200)
        self.assertEqual(client.get("/bots").status_code, 200)
        services.close()

    # -- helpers ---------------------------------------------------------

    def _csrf(self) -> str:
        html = self.client.get("/ui/").data.decode()
        marker = 'name="csrf-token" content="'
        start = html.index(marker) + len(marker)
        return html[start : html.index('"', start)]


if __name__ == "__main__":
    unittest.main()
