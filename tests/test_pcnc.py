"""Tests for the pcnc.py control server.

Run with::

    python3 -m unittest discover -s tests -v

The tests use Flask's in-process test client, so no socket is opened and no
bot is contacted. Peer supplied input (roster files, endpoints, JSON bodies) is
exercised through the public HTTP API to catch regressions in the validation
and authorisation paths.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

TEST_ROOT = Path(tempfile.mkdtemp(prefix="i2cncit-tests-"))
TOKEN = "unit-test-token"

# The configuration module reads its environment at import time.
os.environ.update(
    {
        "C2_TOKEN": TOKEN,
        "C2_BOT_FILE": str(TEST_ROOT / "bots.txt"),
        "C2_COMMAND_FILE": str(TEST_ROOT / "commands.json"),
        "C2_SHARED_DIR": str(TEST_ROOT / "shared_bots"),
        "C2_MAGNET_FILE": str(TEST_ROOT / "magnet_links.txt"),
        "C2_LOG_LEVEL": "CRITICAL",
    }
)

import pcnc

AUTH = {"Authorization": f"Bearer {TOKEN}"}


def reset_state() -> None:
    pcnc.SHARED_DIR.mkdir(parents=True, exist_ok=True)
    for path in (pcnc.BOT_FILE, pcnc.COMMAND_FILE):
        path.write_text("", encoding="utf-8")
    for entry in pcnc.SHARED_DIR.iterdir():
        entry.unlink()
    # The module level limiters are shared across test cases.
    pcnc.COMMAND_LIMIT.reset()
    pcnc.POLL_LIMIT.reset()


class AuthTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_state()
        self.client = pcnc.app.test_client()

    def test_public_endpoints_need_no_token(self) -> None:
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_control_endpoints_reject_missing_token(self) -> None:
        for method, path in (
            ("get", "/bots"),
            ("get", "/check"),
            ("get", "/heartbeat"),
            ("get", "/getcmd/host_abc"),
            ("get", "/queue"),
            ("post", "/sendcmd"),
            ("post", "/runall"),
            ("post", "/broadcast"),
            ("post", "/register"),
            ("post", "/clearcmd"),
        ):
            with self.subTest(method=method, path=path):
                response = self.client.open(path, method=method, json={})
                self.assertEqual(response.status_code, 401)

    def test_control_endpoints_accept_valid_token(self) -> None:
        for method, path in (
            ("get", "/bots"),
            ("get", "/check"),
            ("get", "/queue"),
            ("post", "/sendcmd"),
            ("post", "/runall"),
        ):
            with self.subTest(method=method, path=path):
                response = self.client.open(
                    path,
                    method=method,
                    json={"botid": "host_abc", "cmd": "whoami"},
                    headers=AUTH,
                )
                self.assertEqual(response.status_code, 200)

    def test_wrong_token_is_rejected(self) -> None:
        response = self.client.get("/bots", headers={"Authorization": "Bearer nope"})
        self.assertEqual(response.status_code, 401)

    def test_unknown_route_returns_json(self) -> None:
        response = self.client.get("/nope")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json(), {"error": "Not Found"})


class CommandTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_state()
        self.client = pcnc.app.test_client()

    def post(self, path: str, payload: dict) -> tuple[int, dict]:
        response = self.client.post(path, json=payload, headers=AUTH)
        return response.status_code, response.get_json()

    def test_send_and_fetch_a_command(self) -> None:
        self.assertEqual(
            self.post("/sendcmd", {"botid": "host_abc", "cmd": "whoami"})[0], 200
        )
        body = self.client.get("/getcmd/host_abc", headers=AUTH).get_json()
        self.assertEqual(body["cmd"], "whoami")
        self.assertEqual(body["owner"], "host_abc")

    def test_command_id_changes_when_repeated(self) -> None:
        self.post("/sendcmd", {"botid": "host_abc", "cmd": "whoami"})
        first = self.client.get("/getcmd/host_abc", headers=AUTH).get_json()["id"]
        self.post("/sendcmd", {"botid": "host_abc", "cmd": "whoami"})
        second = self.client.get("/getcmd/host_abc", headers=AUTH).get_json()["id"]
        self.assertNotEqual(first, second)

    def test_runall_queues_a_broadcast_command(self) -> None:
        self.assertEqual(self.post("/runall", {"cmd": "ipconfig"})[0], 200)
        body = self.client.get("/getcmd/host_abc", headers=AUTH).get_json()
        self.assertEqual(body["cmd"], "ipconfig")
        self.assertEqual(body["owner"], pcnc.BROADCAST_KEY)

    def test_per_bot_command_wins_over_broadcast(self) -> None:
        self.post("/runall", {"cmd": "ipconfig"})
        self.post("/sendcmd", {"botid": "host_abc", "cmd": "whoami"})
        body = self.client.get("/getcmd/host_abc", headers=AUTH).get_json()
        self.assertEqual(body["cmd"], "whoami")

    def test_unknown_bot_gets_empty_command(self) -> None:
        body = self.client.get("/getcmd/unknown", headers=AUTH).get_json()
        self.assertEqual(body["cmd"], "")
        self.assertEqual(body["id"], ":0")

    def test_clearcmd_removes_the_queued_command(self) -> None:
        self.post("/runall", {"cmd": "ipconfig"})
        self.assertEqual(
            self.post("/clearcmd", {"botid": "*"}),
            (200, {"cleared": True, "target": "*"}),
        )
        self.assertEqual(
            self.client.get("/getcmd/any", headers=AUTH).get_json()["cmd"], ""
        )

    def test_bad_bodies_are_rejected_not_500(self) -> None:
        for payload, reason in (
            ({}, "missing cmd"),
            ({"botid": "host_abc"}, "missing cmd"),
            ({"botid": "host_abc", "cmd": ""}, "empty cmd"),
            ({"botid": "host_abc", "cmd": "x" * 999999}, "too long"),
            ({"botid": "host_abc", "cmd": "good\x00cmd"}, "NUL byte"),
            ({"botid": "../etc/passwd", "cmd": "whoami"}, "path traversal botid"),
            ({"botid": "host_abc", "cmd": "whoami", "extra": 1}, "extra field ignored"),
        ):
            with self.subTest(reason=reason):
                status, body = self.post("/sendcmd", payload)
                if reason == "extra field ignored":
                    self.assertEqual(status, 200)
                elif reason == "too long":
                    # Rejected by MAX_CONTENT_LENGTH before the handler runs.
                    self.assertEqual(status, 413)
                else:
                    self.assertEqual(status, 400)
                    self.assertIn("error", body)

    def test_malformed_json_body_is_handled(self) -> None:
        response = self.client.post(
            "/sendcmd", data="not json", headers=AUTH, content_type="application/json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.get_json())

    def test_legacy_flat_commands_file_is_migrated(self) -> None:
        pcnc.COMMAND_FILE.write_text(
            json.dumps({"host_abc": "whoami"}), encoding="utf-8"
        )
        store = pcnc.load_store()
        self.assertEqual(store["commands"], {"host_abc": "whoami"})
        body = self.client.get("/getcmd/host_abc", headers=AUTH).get_json()
        self.assertEqual(body["cmd"], "whoami")

    def test_command_file_is_valid_json_after_writes(self) -> None:
        for i in range(20):
            self.post("/sendcmd", {"botid": f"host_{i}", "cmd": f"echo {i}"})
        data = json.loads(pcnc.COMMAND_FILE.read_text(encoding="utf-8"))
        self.assertEqual(len(data["commands"]), 20)


class RosterTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_state()
        self.client = pcnc.app.test_client()

    def test_roster_merges_local_and_shared_entries(self) -> None:
        pcnc.BOT_FILE.write_text("host.local\n", encoding="utf-8")
        (pcnc.SHARED_DIR / "peer.txt").write_text(
            "# comment\n8.8.8.8\n\nhost.local\n", encoding="utf-8"
        )
        self.assertEqual(
            self.client.get("/bots", headers=AUTH).get_json(), ["8.8.8.8", "host.local"]
        )

    def test_partial_and_hidden_files_are_skipped(self) -> None:
        (pcnc.SHARED_DIR / "peer.txt").write_text("8.8.8.8\n", encoding="utf-8")
        (pcnc.SHARED_DIR / ".hidden").write_text("1.1.1.1\n", encoding="utf-8")
        (pcnc.SHARED_DIR / "peer.txt.part").write_text("2.2.2.2\n", encoding="utf-8")
        self.assertEqual(self.client.get("/bots", headers=AUTH).get_json(), ["8.8.8.8"])

    def test_oversized_shared_file_is_skipped(self) -> None:
        (pcnc.SHARED_DIR / "big.txt").write_text("3.3.3.3\n" * 100000, encoding="utf-8")
        pcnc.MAX_SHARED_FILE = 1024
        try:
            self.assertEqual(self.client.get("/bots", headers=AUTH).get_json(), [])
        finally:
            pcnc.MAX_SHARED_FILE = 2 * 1024 * 1024

    def test_register_adds_the_bot_and_its_address(self) -> None:
        response = self.client.post(
            "/register",
            json={"botid": "host_abc", "addr": "10.1.2.3:8080"},
            headers=AUTH,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["botid"], "host_abc")
        # Host comes from the socket peer, port from the agent's report.
        self.assertEqual(response.get_json()["addr"], "127.0.0.1:8080")
        roster = self.client.get("/bots", headers=AUTH).get_json()
        self.assertIn("host_abc", roster)
        self.assertIn("127.0.0.1:8080", roster)

    def test_register_defaults_to_port_80(self) -> None:
        response = self.client.post(
            "/register", json={"botid": "host_abc", "addr": "10.1.2.3"}, headers=AUTH
        )
        self.assertEqual(response.get_json()["addr"], "127.0.0.1")

    def test_register_ignores_a_report_with_a_bad_port(self) -> None:
        response = self.client.post(
            "/register",
            json={"botid": "host_abc", "addr": "10.1.2.3:4444"},
            headers=AUTH,
        )
        self.assertEqual(response.get_json()["addr"], "127.0.0.1")

    def test_register_falls_back_to_an_explicit_address(self) -> None:
        original = pcnc.AUTO_REGISTER_REMOTE_ADDR
        pcnc.AUTO_REGISTER_REMOTE_ADDR = False
        try:
            response = self.client.post(
                "/register",
                json={"botid": "host_abc", "addr": "8.8.8.8:8080"},
                headers=AUTH,
            )
            self.assertEqual(response.get_json()["addr"], "8.8.8.8:8080")
            self.assertIn(
                "8.8.8.8:8080", self.client.get("/bots", headers=AUTH).get_json()
            )
        finally:
            pcnc.AUTO_REGISTER_REMOTE_ADDR = original

    def test_register_rejects_an_invalid_address(self) -> None:
        original = pcnc.AUTO_REGISTER_REMOTE_ADDR
        pcnc.AUTO_REGISTER_REMOTE_ADDR = False
        try:
            for addr in (
                "not a host",
                "http://8.8.8.8",
                "8.8.8.8/run",
                "8.8.8.8:abc",
                42,
            ):
                with self.subTest(addr=addr):
                    response = self.client.post(
                        "/register",
                        json={"botid": "host_abc", "addr": addr},
                        headers=AUTH,
                    )
                    self.assertEqual(response.status_code, 200)
                    self.assertIsNone(response.get_json()["addr"])
                    self.assertEqual(
                        self.client.get("/bots", headers=AUTH).get_json(), ["host_abc"]
                    )
        finally:
            pcnc.AUTO_REGISTER_REMOTE_ADDR = original

    def test_bots_file_only_rewritten_when_changed(self) -> None:
        pcnc.BOT_FILE.write_text("host.local\n", encoding="utf-8")
        before = pcnc.BOT_FILE.read_text(encoding="utf-8")
        self.assertFalse(pcnc.persist_bots(["host.local"]))
        self.assertEqual(pcnc.BOT_FILE.read_text(encoding="utf-8"), before)
        self.assertTrue(pcnc.persist_bots(["host.local", "8.8.8.8"]))
        self.assertEqual(
            pcnc.BOT_FILE.read_text(encoding="utf-8"), "8.8.8.8\nhost.local\n"
        )

    def test_registration_of_the_same_bot_twice_does_not_duplicate(self) -> None:
        for _ in range(3):
            self.client.post("/register", json={"botid": "host_abc"}, headers=AUTH)
        self.assertEqual(
            self.client.get("/bots", headers=AUTH).get_json().count("host_abc"), 1
        )


class TargetValidationTests(unittest.TestCase):
    """Peer supplied endpoints must be validated before any HTTP call."""

    def test_public_targets_are_accepted(self) -> None:
        self.assertEqual(pcnc.build_target_url("8.8.8.8"), "http://8.8.8.8:80/ping")
        self.assertEqual(
            pcnc.build_target_url("8.8.8.8:8080", "/run"), "http://8.8.8.8:8080/run"
        )
        self.assertEqual(
            pcnc.build_target_url("example.com"), "http://example.com:80/ping"
        )

    def test_internal_targets_are_refused_by_default(self) -> None:
        for entry in (
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.5",
            "192.168.1.1",
            "::1",
            "0.0.0.0",
        ):
            with self.subTest(entry=entry):
                self.assertIsNone(pcnc.build_target_url(entry))

    def test_private_targets_can_be_allowed_explicitly(self) -> None:
        original = pcnc.ALLOW_PRIVATE_TARGETS
        pcnc.ALLOW_PRIVATE_TARGETS = True
        try:
            self.assertEqual(
                pcnc.build_target_url("127.0.0.1"), "http://127.0.0.1:80/ping"
            )
        finally:
            pcnc.ALLOW_PRIVATE_TARGETS = original

    def test_malformed_endpoints_are_refused(self) -> None:
        for entry in (
            "",
            "not a host",
            "http://8.8.8.8",
            "8.8.8.8/run",
            "user@8.8.8.8",
            "8.8.8.8:99999",
            "host:notaport",
            "8.8.8.8:99999/ping",
            "1.1.1.1:0",
        ):
            with self.subTest(entry=entry):
                self.assertIsNone(pcnc.build_target_url(entry))

    def test_port_allowlist_is_enforced(self) -> None:
        self.assertIsNone(pcnc.build_target_url("8.8.8.8:4444"))
        original = pcnc.ALLOWED_PORTS
        pcnc.ALLOWED_PORTS = frozenset({4444})
        try:
            self.assertEqual(
                pcnc.build_target_url("8.8.8.8:4444"), "http://8.8.8.8:4444/ping"
            )
        finally:
            pcnc.ALLOWED_PORTS = original


class RateLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_state()
        self.limiter = pcnc.RateLimiter(limit=3, window=60.0)

    def test_limit_is_enforced(self) -> None:
        allowed = [self.limiter.allow("test", "1.2.3.4") for _ in range(5)]
        self.assertEqual(allowed, [True, True, True, False, False])

    def test_limit_is_per_key(self) -> None:
        self.assertTrue(self.limiter.allow("test", "1.1.1.1"))
        self.assertTrue(self.limiter.allow("test", "2.2.2.2"))

    def test_cleanup_keeps_memory_bounded(self) -> None:
        limiter = pcnc.RateLimiter(limit=1, window=1.0, max_keys=8)
        for i in range(200):
            limiter.allow("test", f"10.0.0.{i}")
        self.assertLessEqual(len(limiter._hits), 8)


class BindModeTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_state()

    def test_tokenless_servers_stay_local(self) -> None:
        original = pcnc.TOKEN
        pcnc.TOKEN = ""
        try:
            self.assertEqual(pcnc.resolve_bind_address("0.0.0.0"), "127.0.0.1")
            self.assertEqual(pcnc.resolve_bind_address(""), "127.0.0.1")
            self.assertEqual(pcnc.resolve_bind_address("::"), "127.0.0.1")
        finally:
            pcnc.TOKEN = original

    def test_tokenless_servers_can_override_explicitly(self) -> None:
        original, override = pcnc.TOKEN, pcnc._env_bool
        pcnc.TOKEN = ""
        pcnc._env_bool = lambda name, default=False: name == "C2_ALLOW_INSECURE"
        try:
            self.assertEqual(pcnc.resolve_bind_address("0.0.0.0"), "0.0.0.0")
        finally:
            pcnc.TOKEN, pcnc._env_bool = original, override

    def test_authenticated_servers_keep_the_configured_address(self) -> None:
        self.assertEqual(pcnc.resolve_bind_address("0.0.0.0"), "0.0.0.0")


if __name__ == "__main__":
    unittest.main()
