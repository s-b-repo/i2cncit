"""Tests for the bot client: policy gating, retries and I2P routing.

Network calls are mocked, so the suite is deterministic and needs no live host.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests

from i2cncit.botcomms import BotClient, close_pools
from i2cncit.config import Settings
from i2cncit.scope import EngagementScope

_ROOT_TMP = tempfile.TemporaryDirectory(prefix="ROOT-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


TOKEN = "bot-test-token"


def settings(**overrides):
    base = ROOT / "case"
    base.mkdir(parents=True, exist_ok=True)
    kwargs = {
        "base_dir": base,
        "shared_dir": base / "shared",
        "bot_file": base / "bots.txt",
        "command_file": base / "commands.json",
        "magnet_file": base / "magnet_links.txt",
        "audit_file": base / "audit.log",
        "scope_file": None,
        "db_file": base / "unit.db",
        "token": TOKEN,
        "http_timeout": 2.0,
        "bot_retries": 1,
        "bot_backoff": 0.01,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def fake_response(status: int = 200, text: str = "pong") -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = text.encode("utf-8")
    return response


class BotClientTests(unittest.TestCase):
    def tearDown(self) -> None:
        close_pools()

    # -- policy gating ---------------------------------------------------

    def test_refuses_an_out_of_scope_target(self) -> None:
        scope = EngagementScope(None, required=True)
        client = BotClient(settings(), scope=scope)
        self.assertIsNone(client.ping("10.0.0.5"))
        self.assertEqual(client.url_for("10.0.0.5", "/ping"), (None, False))

    def test_refuses_a_private_target_by_default(self) -> None:
        client = BotClient(settings())
        for entry in ("127.0.0.1", "169.254.169.254", "192.168.1.1"):
            with self.subTest(entry=entry):
                self.assertIsNone(client.ping(entry))
                self.assertEqual(client.url_for(entry, "/ping"), (None, False))

    def test_malformed_targets_are_refused_without_a_socket(self) -> None:
        client = BotClient(settings())
        for entry in ("", "not a host", "8.8.8.8:4444", "http://8.8.8.8"):
            with self.subTest(entry=entry):
                self.assertEqual(client.url_for(entry, "/ping"), (None, False))

    # -- I2P routing -----------------------------------------------------

    def test_i2p_targets_are_routed_through_the_proxy(self) -> None:
        client = BotClient(settings())
        url, via_proxy = client.url_for("gateway.b32.i2p", "/ping")
        self.assertEqual(url, "http://gateway.b32.i2p/ping")
        self.assertTrue(via_proxy)
        url, via_proxy = client.url_for("8.8.8.8", "/ping")
        self.assertEqual(url, "http://8.8.8.8:80/ping")
        self.assertFalse(via_proxy)

    def test_i2p_calls_pass_the_proxy_to_requests(self) -> None:
        client = BotClient(settings())
        with mock.patch.object(client, "_request") as request_mock:
            request_mock.return_value = fake_response()
            self.assertIsNotNone(client.ping("gateway.b32.i2p"))
            _url, _path, _payload, proxies = request_mock.call_args[0]
            self.assertEqual(
                proxies,
                {"http": "http://127.0.0.1:4444", "https": "http://127.0.0.1:4444"},
            )

    # -- responses -------------------------------------------------------

    def test_successful_ping_needs_pong(self) -> None:
        client = BotClient(settings())
        with mock.patch.object(
            client, "_request", return_value=fake_response(200, "pong")
        ):
            self.assertEqual(client.ping("8.8.8.8"), "8.8.8.8")
        with mock.patch.object(
            client, "_request", return_value=fake_response(200, "hello")
        ):
            self.assertIsNone(client.ping("8.8.8.8"))
        with mock.patch.object(
            client, "_request", return_value=fake_response(404, "nope")
        ):
            self.assertIsNone(client.ping("8.8.8.8"))

    def test_sends_the_token(self) -> None:
        client = BotClient(settings())
        with mock.patch("i2cncit.botcomms._session") as ses:
            ses.return_value.get.return_value = fake_response()
            self.assertEqual(client.ping("8.8.8.8"), "8.8.8.8")
            kwargs = ses.return_value.get.call_args[1]
            self.assertEqual(kwargs["headers"].get("X-Auth-Token"), TOKEN)

    def test_transport_error_is_retried_then_reported(self) -> None:
        client = BotClient(settings(bot_retries=2, bot_backoff=0.001))
        with mock.patch.object(
            client, "_request", side_effect=requests.ConnectionError("refused")
        ) as req:
            result = client.call("8.8.8.8", "/ping")
            self.assertFalse(result.ok)
            self.assertEqual(result.detail, "ConnectionError")
            self.assertEqual(req.call_count, 3)

    def test_5xx_is_retried(self) -> None:
        client = BotClient(settings(bot_retries=1))
        with mock.patch.object(
            client, "_request", return_value=fake_response(503)
        ) as req:
            result = client.call("8.8.8.8", "/ping")
            self.assertFalse(result.ok)
            self.assertEqual(result.detail, "HTTP 503")
            self.assertEqual(req.call_count, 2)

    def test_4xx_is_not_retried(self) -> None:
        client = BotClient(settings(bot_retries=2))
        with mock.patch.object(
            client, "_request", return_value=fake_response(404)
        ) as req:
            result = client.call("8.8.8.8", "/ping")
            self.assertFalse(result.ok)
            self.assertEqual(req.call_count, 1)

    def test_push_returns_the_bot_status(self) -> None:
        client = BotClient(settings(bot_retries=0))
        with mock.patch.object(
            client, "_request", return_value=fake_response(200, '{"ok":1}')
        ) as req:
            result = client.push("8.8.8.8", "whoami")
            self.assertTrue(result.ok)
            self.assertIn("run", req.call_args[0][1])

    # -- bulk ------------------------------------------------------------

    def test_map_returns_results_in_roster_order(self) -> None:
        client = BotClient(settings())
        self.assertEqual(
            client.map(["a", "b", "c"], lambda e: e.upper()), ["A", "B", "C"]
        )

    def test_map_survives_a_task_that_raises(self) -> None:
        client = BotClient(settings())
        # The call itself raises inside the worker; map() must report a failure
        # for that entry rather than lose the whole batch.
        with mock.patch.object(client, "_request", side_effect=RuntimeError("boom")):
            sent, failures = client.broadcast(["8.8.8.8", "9.9.9.9"], "whoami")
        self.assertEqual(sent, 0)
        self.assertEqual(len(failures), 2)

    def test_map_of_an_empty_roster(self) -> None:
        client = BotClient(settings())
        self.assertEqual(client.map([], lambda e: e), [])

    def test_broadcast_counts_failures_per_host(self) -> None:
        client = BotClient(settings(bot_retries=0))

        def per_host(url, _path, _payload, _proxies):
            return fake_response(200 if "8.8.8.8" in url else 404, "pong")

        with mock.patch.object(client, "_request", side_effect=per_host):
            sent, failures = client.broadcast(["8.8.8.8", "9.9.9.9"], "whoami")
        self.assertEqual(sent, 1)
        self.assertEqual(len(failures), 1)
        self.assertIn("9.9.9.9", failures[0])


if __name__ == "__main__":
    unittest.main()
