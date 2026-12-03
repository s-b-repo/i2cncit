"""Tests for the reference agent's push-channel guards.

The agent is imported with the environment already set, because it reads its
configuration at import time.
"""

from __future__ import annotations

import importlib
import os
import unittest


def _status(response) -> int:
    """Flask route helpers return either a Response or a (body, status) tuple."""
    return response[1] if isinstance(response, tuple) else response.status_code


def load_agent(**env):
    for key in ("C2_TOKEN", "BOT_ALLOWED_C2"):
        os.environ.pop(key, None)
    os.environ.update({k: str(v) for k, v in env.items()})
    module = importlib.reload(importlib.import_module("examplebotforvictim"))
    return module


class AgentTests(unittest.TestCase):
    def tearDown(self) -> None:
        os.environ.pop("C2_TOKEN", None)
        os.environ.pop("BOT_ALLOWED_C2", None)

    def test_health_is_gated_like_the_other_endpoints(self) -> None:
        agent = load_agent(C2_TOKEN="secret-token")
        with agent.app.test_request_context("/health", method="GET"):
            self.assertEqual(_status(agent.health()), 401)

    def test_health_answers_an_authenticated_caller(self) -> None:
        agent = load_agent(C2_TOKEN="secret-token")
        with agent.app.test_request_context(
            "/health", method="GET", headers={"Authorization": "Bearer secret-token"}
        ):
            response = agent.health()
            self.assertEqual(_status(response), 200)
            self.assertEqual(response.get_json()["auth_required"], True)

    def test_an_ipv4_mapped_ipv6_peer_matches_its_ipv4_entry(self) -> None:
        agent = load_agent(C2_TOKEN="secret-token", BOT_ALLOWED_C2="10.0.0.5")
        with agent.app.test_request_context(
            "/run",
            method="POST",
            headers={"Authorization": "Bearer secret-token"},
            environ_base={"REMOTE_ADDR": "::ffff:10.0.0.5"},
            json={"cmd": "id"},
        ):
            self.assertEqual(_status(agent.run_from_push()), 200)

    def test_a_host_port_entry_matches_on_the_host_part(self) -> None:
        agent = load_agent(C2_TOKEN="secret-token", BOT_ALLOWED_C2="10.0.0.5:8080")
        with agent.app.test_request_context(
            "/run",
            method="POST",
            headers={"Authorization": "Bearer secret-token"},
            environ_base={"REMOTE_ADDR": "10.0.0.5"},
            json={"cmd": "id"},
        ):
            self.assertEqual(_status(agent.run_from_push()), 200)

    def test_an_unlisted_source_is_refused(self) -> None:
        agent = load_agent(C2_TOKEN="secret-token", BOT_ALLOWED_C2="10.0.0.5")
        with agent.app.test_request_context(
            "/run",
            method="POST",
            headers={"Authorization": "Bearer secret-token"},
            environ_base={"REMOTE_ADDR": "203.0.113.9"},
            json={"cmd": "id"},
        ):
            self.assertEqual(_status(agent.run_from_push()), 403)