"""Tests for the HTTP API: auth, scope, commands and audit behaviour.

These use Flask's in-process client, so no socket is opened and no bot is
contacted. Peer-supplied input is exercised through the public API to catch
regressions in the validation and authorisation paths.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import unittest
from pathlib import Path

from i2cncit.app import create_app, registration_address
from i2cncit.config import Settings
from i2cncit.crypto import generate_master_key
from i2cncit.errors import ConfigError
from i2cncit.forum import generate_identity
from i2cncit.operators import OperatorStore
from i2cncit.scope import EngagementScope

# Silence the framework's WARNING output during the suite. This lives here
# rather than in tests/__init__.py because `unittest discover -s tests` imports
# the test modules as top-level modules, so the package is never initialised.
logging.getLogger("i2cncit").setLevel(logging.CRITICAL)
logging.getLogger("werkzeug").setLevel(logging.CRITICAL)

TOKEN = "unit-test-token"
_ROOT_TMP = tempfile.TemporaryDirectory(prefix="ROOT-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


AUTH = {"Authorization": f"Bearer {TOKEN}"}

SCOPE = {
    "engagement": {"id": "PT-TEST-1", "client": "TestCo", "authorized_by": "qa"},
    "targets": ["10.0.0.5", "lab-host_0a1b2c3d4e", "gateway.b32.i2p"],
    "ranges": ["10.0.0.0/24", "203.0.113.0/24"],
}


def build(scope_required: bool = True, remote_addr: str = "10.0.0.9", **overrides):
    """Build an app rooted in its own directory."""
    base = ROOT / overrides.pop("_name", self_name())
    token = overrides.pop("_token", TOKEN)
    base.mkdir(parents=True, exist_ok=True)
    (base / "shared_bots").mkdir(exist_ok=True)
    scope_file = base / "scope.json"
    scope_file.write_text(json.dumps(SCOPE), encoding="utf-8")
    (base / "bots.txt").touch()
    (base / "commands.json").write_text("{}", encoding="utf-8")

    settings = Settings(
        base_dir=base,
        shared_dir=base / "shared_bots",
        bot_file=base / "bots.txt",
        command_file=base / "commands.json",
        magnet_file=base / "magnet_links.txt",
        audit_file=base / "audit.log",
        scope_file=scope_file,
        db_file=base / "unit.db",
        token=token,
        operator="unit-test",
        scope_required=scope_required,
        auto_register_remote_addr=True,
        **overrides,
    )
    app, services = create_app(settings, init_state=False)
    app.testing = True
    return app, services, base


def self_name() -> str:
    import uuid

    return uuid.uuid4().hex[:8]


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.app, self.services, self.base = build(scope_required=True)
        self.client = self.app.test_client()
        # The test client reports the address the request appears to come from.
        self.client.environ_base["REMOTE_ADDR"] = "10.0.0.9"

    def tearDown(self) -> None:
        self.services.close()


class AuthTests(Base):
    def test_root_requires_no_token(self) -> None:
        data = self.client.get("/").get_json()
        self.assertTrue(data["auth_required"])
        self.assertEqual(data["service"], "i2cncit-pcnc")

    def test_every_control_endpoint_rejects_a_missing_token(self) -> None:
        for method, path in (
            ("get", "/bots"),
            ("get", "/check"),
            ("get", "/queue"),
            ("get", "/scope"),
            ("get", "/audit"),
            ("get", "/heartbeat"),
            ("get", "/getcmd/host"),
            ("post", "/sendcmd"),
            ("post", "/runall"),
            ("post", "/broadcast"),
            ("post", "/register"),
            ("post", "/clearcmd"),
        ):
            with self.subTest(method=method, path=path):
                response = self.client.open(path, method=method, json={})
                self.assertEqual(response.status_code, 401)

    def test_valid_token_is_accepted(self) -> None:
        self.assertEqual(self.client.get("/bots", headers=AUTH).status_code, 200)

    def test_wrong_token_is_rejected(self) -> None:
        response = self.client.get("/bots", headers={"Authorization": "Bearer nope"})
        self.assertEqual(response.status_code, 401)

    def test_alt_header_is_accepted(self) -> None:
        response = self.client.get("/bots", headers={"X-Auth-Token": TOKEN})
        self.assertEqual(response.status_code, 200)

    def test_errors_are_json_not_html(self) -> None:
        response = self.client.get("/nope")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "Not Found"})


class NoOperatorStoreTests(unittest.TestCase):
    """The flat-token deployment: a shared C2_TOKEN and no operator accounts.

    This is the recommended set-up in docs/DEPLOY.md, and it is also the state
    the server falls back to when the operator database cannot be opened (a
    wrong master key, a corrupt file, C2_DB_REQUIRED=0). resolve() used to
    return admin as soon as there was no store, without asking whether a shared
    token had been configured -- so a C2 whose only credential was C2_TOKEN ran
    with no authentication at all, and even logged that it required one.
    """

    def setUp(self) -> None:
        self.app, self.services, self.base = build(db_enabled=False)
        self.client = self.app.test_client()
        self.client.environ_base["REMOTE_ADDR"] = "10.0.0.9"

    def tearDown(self) -> None:
        self.services.close()

    def test_without_the_token_the_control_plane_is_closed(self) -> None:
        response = self.client.get("/scope")
        self.assertEqual(response.status_code, 401)

    def test_a_wrong_token_does_not_open_it_either(self) -> None:
        response = self.client.get(
            "/scope", headers={"Authorization": "Bearer nope"}
        )
        self.assertEqual(response.status_code, 401)

    def test_the_configured_token_does(self) -> None:
        self.assertEqual(
            self.client.get("/scope", headers={"X-Auth-Token": TOKEN}).status_code,
            200,
        )

    def test_write_endpoints_are_gated_too(self) -> None:
        for method, path in (("post", "/sendcmd"), ("post", "/broadcast")):
            with self.subTest(method=method, path=path):
                self.assertEqual(
                    self.client.open(path, method=method, json={}).status_code, 401
                )

    def test_no_token_and_no_store_stays_open_documented(self) -> None:
        """With *nothing* configured, auth is off -- and that is on purpose."""
        app, services, _base = build(db_enabled=False, _token="")
        client = app.test_client()
        client.environ_base["REMOTE_ADDR"] = "10.0.0.9"
        try:
            self.assertEqual(client.get("/scope").status_code, 200)
        finally:
            services.close()


class ScopeGateTests(Base):
    """The governance control: nothing outside the engagement is touched."""

    def test_register_from_an_out_of_scope_address_is_refused(self) -> None:
        self.client.environ_base["REMOTE_ADDR"] = "10.1.0.9"
        response = self.client.post(
            "/register", json={"botid": "host_abc"}, headers=AUTH
        )
        self.assertEqual(response.status_code, 403)
        self.assertIn("scope", response.get_json()["error"])
        self.assertNotIn("host_abc", self.client.get("/bots", headers=AUTH).get_json())

    def test_register_from_an_in_scope_address_is_accepted(self) -> None:
        self.client.environ_base["REMOTE_ADDR"] = "10.0.0.9"
        response = self.client.post(
            "/register", json={"botid": "host_abc"}, headers=AUTH
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["addr"], "10.0.0.9")
        self.assertIn("host_abc", self.client.get("/bots", headers=AUTH).get_json())

    def test_register_reports_the_listen_port_from_the_agent(self) -> None:
        self.client.environ_base["REMOTE_ADDR"] = "10.0.0.9"
        response = self.client.post(
            "/register",
            json={"botid": "host_abc", "addr": "10.9.9.9:8080"},
            headers=AUTH,
        )
        self.assertEqual(response.get_json()["addr"], "10.0.0.9:8080")

    def test_command_to_an_out_of_scope_bot_is_refused(self) -> None:
        response = self.client.post(
            "/sendcmd", json={"botid": "evil-host_1", "cmd": "whoami"}, headers=AUTH
        )
        # A bot id that is not a scope entry is out of scope.
        self.assertEqual(response.status_code, 403)

    def test_command_to_an_in_scope_bot_is_queued(self) -> None:
        response = self.client.post(
            "/sendcmd",
            json={"botid": "lab-host_0a1b2c3d4e", "cmd": "whoami"},
            headers=AUTH,
        )
        self.assertEqual(response.status_code, 200)

    def test_broadcast_separates_out_of_scope_entries(self) -> None:
        (self.base / "bots.txt").write_text(
            "10.0.0.5\n203.0.113.7\n10.9.9.9\n", encoding="utf-8"
        )
        self.services.roster.reload()
        data = self.client.post(
            "/broadcast", json={"cmd": "whoami"}, headers=AUTH
        ).get_json()
        self.assertEqual(data["total"], 2)
        self.assertIn("10.9.9.9", data["out_of_scope"])
        self.assertEqual(data["sent"], 0)  # nothing is alive in the test

    def test_no_scope_file_means_fail_closed(self) -> None:
        app, services, _base = build(scope_required=True)
        # Replace the scope object rather than mutating the frozen settings.
        services.scope = EngagementScope(None, required=True)
        services.bots.scope = services.scope
        client = app.test_client()
        client.environ_base["REMOTE_ADDR"] = "10.0.0.9"
        response = client.post("/register", json={"botid": "host_abc"}, headers=AUTH)
        self.assertEqual(response.status_code, 403)
        self.assertIn("scope", response.get_json()["error"])


class CommandTests(Base):
    def post(self, path, payload):
        return self.client.post(path, json=payload, headers=AUTH)

    def test_send_and_fetch(self) -> None:
        bot = "lab-host_0a1b2c3d4e"
        self.assertEqual(
            self.post("/sendcmd", {"botid": bot, "cmd": "whoami"}).status_code, 200
        )
        body = self.client.get(f"/getcmd/{bot}", headers=AUTH).get_json()
        self.assertEqual(body["cmd"], "whoami")
        self.assertEqual(body["owner"], bot)

    def test_requeue_same_command_changes_the_id(self) -> None:
        bot = "lab-host_0a1b2c3d4e"
        self.post("/sendcmd", {"botid": bot, "cmd": "whoami"})
        first = self.client.get(f"/getcmd/{bot}", headers=AUTH).get_json()["id"]
        self.post("/sendcmd", {"botid": bot, "cmd": "whoami"})
        second = self.client.get(f"/getcmd/{bot}", headers=AUTH).get_json()["id"]
        self.assertNotEqual(first, second)

    def test_runall_reaches_any_in_scope_bot(self) -> None:
        self.assertEqual(self.post("/runall", {"cmd": "ipconfig"}).status_code, 200)
        for bot in ("lab-host_0a1b2c3d4e", "10.0.0.5", "gateway.b32.i2p"):
            with self.subTest(bot=bot):
                self.assertEqual(
                    self.client.get(f"/getcmd/{bot}", headers=AUTH).get_json()["cmd"],
                    "ipconfig",
                )

    def test_specific_command_beats_broadcast(self) -> None:
        bot = "lab-host_0a1b2c3d4e"
        self.post("/runall", {"cmd": "ipconfig"})
        self.post("/sendcmd", {"botid": bot, "cmd": "whoami"})
        self.assertEqual(
            self.client.get(f"/getcmd/{bot}", headers=AUTH).get_json()["cmd"], "whoami"
        )

    def test_clear_removes_broadcast_and_specific(self) -> None:
        self.post("/runall", {"cmd": "ipconfig"})
        self.assertEqual(
            self.post("/clearcmd", {"botid": "*"}).get_json()["cleared"], True
        )
        self.assertEqual(
            self.client.get("/getcmd/anything", headers=AUTH).get_json()["cmd"], ""
        )

    def test_queue_lists_pending_work(self) -> None:
        bot = "lab-host_0a1b2c3d4e"
        self.post("/runall", {"cmd": "a"})
        self.post("/sendcmd", {"botid": bot, "cmd": "b"})
        data = self.client.get("/queue", headers=AUTH).get_json()
        self.assertEqual(data["total"], 2)
        self.assertTrue(data["broadcast"])

    def test_bad_bodies_return_400_not_500(self) -> None:
        for payload, reason, expected in (
            ({}, "missing", 400),
            ({"botid": "b", "cmd": ""}, "empty", 400),
            ({"botid": "../etc", "cmd": "ls"}, "bad botid", 400),
            ({"botid": "b", "cmd": "a\x00b"}, "nul", 400),
            ({"botid": "b", "cmd": "x" * 999999}, "too long", 413),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(self.post("/sendcmd", payload).status_code, expected)

    def test_malformed_json_returns_400(self) -> None:
        response = self.client.post(
            "/sendcmd", data="not json", headers=AUTH, content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)

    def test_store_stays_valid_json_after_many_writes(self) -> None:
        for i in range(20):
            self.post("/sendcmd", {"botid": f"10.0.0.{i}", "cmd": f"echo {i}"})
        data = json.loads(
            self.base.joinpath("commands.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(data["commands"]), 20)


class AuditTests(Base):
    def test_every_action_is_recorded(self) -> None:
        bot = "lab-host_0a1b2c3d4e"
        self.client.post("/sendcmd", json={"botid": bot, "cmd": "whoami"}, headers=AUTH)
        self.client.post("/runall", json={"cmd": "ipconfig"}, headers=AUTH)
        records = self.client.get("/audit", headers=AUTH).get_json()["records"]
        actions = sorted(r["action"] for r in records)
        self.assertIn("sendcmd", actions)
        self.assertIn("runall", actions)

    def test_denied_actions_are_recorded_as_denied(self) -> None:
        self.client.post(
            "/sendcmd", json={"botid": "evil-host_1", "cmd": "x"}, headers=AUTH
        )
        records = self.client.get("/audit", headers=AUTH).get_json()["records"]
        denied = [r for r in records if r.get("scope_allowed") is False]
        self.assertTrue(denied)
        self.assertEqual(denied[0]["action"], "sendcmd_denied")

    def test_audit_records_namethe_operator_not_the_token(self) -> None:
        self.client.post("/runall", json={"cmd": "x"}, headers=AUTH)
        log = (self.base / "audit.log").read_text(encoding="utf-8")
        self.assertIn("unit-test", log)
        self.assertNotIn(TOKEN, log)


class GetcmdScopeTests(Base):
    """A registered bot may fetch; an out-of-scope one may not."""

    def test_a_registered_bot_fetches_its_own_command(self) -> None:
        # The bug this guards: /getcmd checked the identifier while /sendcmd
        # checked the roster, so a bot that registered from an in-scope address
        # could be sent a command and then refused it.
        bot = "lab-host_0a1b2c3d4e"
        response = self.client.post(
            "/sendcmd", json={"botid": bot, "cmd": "whoami"}, headers=AUTH
        )
        self.assertEqual(response.status_code, 200)
        fetched = self.client.get(f"/getcmd/{bot}", headers=AUTH)
        self.assertEqual(fetched.status_code, 200)
        self.assertEqual(fetched.get_json()["cmd"], "whoami")

    def test_a_queued_command_for_an_out_of_scope_bot_is_refused(self) -> None:
        self.services.commands.set("evil-host_1", "secret-payload")
        response = self.client.get("/getcmd/evil-host_1", headers=AUTH)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("secret-payload", response.get_data(as_text=True))

    def test_an_unknown_bot_gets_an_empty_command_not_a_403(self) -> None:
        # Nothing is queued for it, so there is nothing to leak and the bot
        # should be able to poll without an error.
        response = self.client.get("/getcmd/never-heard-of", headers=AUTH)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["cmd"], "")

    def test_the_broadcast_queue_is_reachable_by_any_bot(self) -> None:
        self.client.post("/runall", json={"cmd": "ipconfig"}, headers=AUTH)
        response = self.client.get("/getcmd/any-bot-at-all", headers=AUTH)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["cmd"], "ipconfig")


class HeartbeatTests(Base):
    def test_heartbeat_reports_out_of_scope_entries(self) -> None:
        (self.base / "bots.txt").write_text("10.0.0.5\n10.9.9.9\n", encoding="utf-8")
        self.services.roster.reload()
        data = self.client.get("/heartbeat", headers=AUTH).get_json()
        self.assertEqual(data["out_of_scope"], ["10.9.9.9"])
        self.assertEqual(data["alive"], [])


class RegistrationAddressTests(Base):
    def test_explicit_address_mode_ignores_the_socket_peer(self) -> None:
        # Behind a reverse proxy the socket peer is the proxy, not the bot, so
        # the operator opts out and the agent's own report is used instead.
        settings = Settings(
            base_dir=self.base,
            shared_dir=self.base / "shared_bots",
            bot_file=self.base / "bots.txt",
            command_file=self.base / "commands.json",
            magnet_file=self.base / "magnet_links.txt",
            audit_file=self.base / "audit.log",
            scope_file=self.base / "scope.json",
            db_file=self.base / "unit.db",
            token=TOKEN,
            auto_register_remote_addr=False,
        )
        services = type(self.services)(settings)
        with self.app.test_request_context(
            "/register", environ_base={"REMOTE_ADDR": "10.0.0.9"}
        ):
            self.assertEqual(
                registration_address({"addr": "10.0.0.5:8080"}, services),
                "10.0.0.5:8080",
            )
            self.assertIsNone(registration_address({}, services))
            self.assertIsNone(registration_address({"addr": "not a host"}, services))

    def test_default_mode_uses_the_socket_peer_as_the_host(self) -> None:
        with self.app.test_request_context(
            "/register", environ_base={"REMOTE_ADDR": "10.0.0.9"}
        ):
            self.assertEqual(
                registration_address({"addr": "10.9.9.9:8080"}, self.services),
                "10.0.0.9:8080",
            )
            self.assertEqual(registration_address({}, self.services), "10.0.0.9")


class RateLimitTests(Base):
    def test_limits_bound_request_rate(self) -> None:
        statuses = [
            self.client.post(
                "/sendcmd", json={"botid": "10.0.0.5", "cmd": "x"}, headers=AUTH
            ).status_code
            for _ in range(self.services.settings.command_rate_limit + 5)
        ]
        self.assertIn(429, statuses)

    def test_retry_after_header_is_present(self) -> None:
        for _ in range(self.services.settings.command_rate_limit + 2):
            response = self.client.post(
                "/sendcmd", json={"botid": "10.0.0.5", "cmd": "x"}, headers=AUTH
            )
        self.assertEqual(response.status_code, 429)
        self.assertIn("Retry-After", response.headers)

    def test_unauthenticated_floods_are_limited_too(self) -> None:
        # The limiter used to sit *inside* require_auth, so every 401 was free:
        # an attacker without a token could drive the limiters' key growth and
        # the argon2 verification of each request without ever being counted.
        limit = self.services.settings.command_rate_limit + 3
        statuses = [
            self.client.post("/sendcmd", json={"botid": "10.0.0.5", "cmd": "x"}).status_code
            for _ in range(limit)
        ]
        self.assertEqual(statuses.count(401), limit - 3)
        self.assertEqual(statuses.count(429), 3)


class ForumApiTests(Base):
    """The board API: pagination and the per-peer federation policy."""

    def setUp(self) -> None:
        # The master key must be set *before* the app is built: the database
        # (and its keyring) is opened during super().setUp(), and a key that
        # changes afterwards cannot unwrap the DEK that was just stored.
        # Save and restore rather than pop: other test modules install their
        # own key at import time, and removing it breaks them.
        self._saved_master = os.environ.get("C2_MASTER_KEY")
        os.environ["C2_MASTER_KEY"] = generate_master_key()
        super().setUp()
        # Sealing an identity secret needs a data key, exactly like a
        # deployment: with the key set above the services already have one.
        address, secret = generate_identity()
        self._author = address
        self.services.forum.add_identity(address, "tester", secret)

    def tearDown(self) -> None:
        if self._saved_master is None:
            os.environ.pop("C2_MASTER_KEY", None)
        else:
            os.environ["C2_MASTER_KEY"] = self._saved_master
        super().tearDown()

    def _seed(self, count: int) -> None:
        for index in range(count):
            self.services.forum.author_post(
                f"finding {index}", self._author, board="perf", difficulty=0
            )

    def test_the_board_endpoint_honours_the_limit_parameter(self) -> None:
        # The federation client asks for limit=500; the route used to ignore it
        # and answer with the store's 200 default, so a board's tail past 200
        # posts could never be pulled by anybody.
        self._seed(250)
        response = self.client.get(
            "/forum/boards/perf?limit=500", headers=AUTH
        )
        posts = response.get_json()["posts"]
        self.assertEqual(len(posts), 250)

    def test_the_limit_is_clamped(self) -> None:
        self._seed(5)
        body = self.client.get(
            "/forum/boards/perf?limit=99999", headers=AUTH
        ).get_json()["posts"]
        self.assertEqual(len(body), 5)
        zero = self.client.get(
            "/forum/boards/perf?limit=0", headers=AUTH
        ).get_json()["posts"]
        self.assertEqual(len(zero), 1)


class ConfigValidationTests(unittest.TestCase):
    def test_construction_rejects_bad_values(self) -> None:
        base = ROOT / "bad-settings"
        base.mkdir(exist_ok=True)
        kwargs = {
            "base_dir": base,
            "shared_dir": base,
            "bot_file": base / "b",
            "command_file": base / "c",
            "magnet_file": base / "m",
            "audit_file": None,
            "scope_file": None,
            "db_file": base / "unit.db",
        }
        with self.assertRaises(ConfigError):
            Settings(**kwargs, port=0)
        with self.assertRaises(ConfigError):
            Settings(**kwargs, bot_workers=0)
        with self.assertRaises(ConfigError):
            Settings(**kwargs, tls_cert="x")
        with self.assertRaises(ConfigError):
            Settings(**kwargs, http_timeout=-1)


if __name__ == "__main__":
    unittest.main()
