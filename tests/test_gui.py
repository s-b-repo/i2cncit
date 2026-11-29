"""Tests for the GUI's view model and controller.

The Tk widgets need a display, so these tests exercise the parts that hold the
decisions: the view model (what a row means) and the controller (which endpoint
an action calls). The API client is faked so no server is contacted.
"""

from __future__ import annotations

import unittest
from unittest import mock

from i2cncit.gui import (
    Controller,
    bot_rows,
    heartbeat_state,
    scope_warnings,
    token_source,
)


class FakeClient:
    """Stands in for ApiClient and records what the Controller asked for."""

    def __init__(self, routes: dict | None = None):
        self.routes = routes or {}
        self.calls: list[tuple[str, str, dict]] = []

    def get(self, path: str):
        self.calls.append(("GET", path, {}))
        if path.startswith("/audit"):
            return {"records": self.routes.get(path, [])}
        return self.routes.get(path, {})

    def post(self, path: str, payload: dict):
        self.calls.append(("POST", path, payload))
        return self.routes.get(path, {"status": "ok"})


def fake_client() -> FakeClient:
    return FakeClient()


class ControllerTests(unittest.TestCase):
    def test_reads_hit_the_expected_endpoints(self) -> None:
        client = fake_client()
        controller = Controller(client)
        controller.status()
        controller.roster()
        controller.scope()
        controller.queue()
        controller.heartbeat()
        controller.audit(limit=25)
        self.assertEqual(
            client.calls,
            [
                ("GET", "/check", {}),
                ("GET", "/bots", {}),
                ("GET", "/scope", {}),
                ("GET", "/queue", {}),
                ("GET", "/heartbeat", {}),
                ("GET", "/audit?limit=25", {}),
            ],
        )

    def test_audit_limit_is_honoured(self) -> None:
        client = fake_client()
        Controller(client).audit(limit=7)
        self.assertEqual(client.calls[0][1], "/audit?limit=7")

    def test_writes_hit_the_expected_endpoints(self) -> None:
        client = fake_client()
        controller = Controller(client)
        controller.send("host_a", "whoami")
        controller.runall("ipconfig")
        controller.push("hostname")
        controller.clear("*")
        self.assertEqual(
            [call[1] for call in client.calls],
            ["/sendcmd", "/runall", "/broadcast", "/clearcmd"],
        )
        self.assertEqual(client.calls[0][2], {"botid": "host_a", "cmd": "whoami"})
        self.assertEqual(client.calls[1][2], {"cmd": "ipconfig"})
        self.assertEqual(client.calls[3][2], {"botid": "*"})

    def test_controller_propagates_errors_from_the_client(self) -> None:
        client = FakeClient()
        client.get = mock.Mock(side_effect=RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            Controller(client).status()


class BotRowsTests(unittest.TestCase):
    def test_marks_in_and_out_of_scope_entries(self) -> None:
        rows = bot_rows(
            ["10.0.0.5", "10.0.0.9", "lab-pc_0a1b2c3d4e"],
            {"targets": ["10.0.0.5", "lab-pc_0a1b2c3d4e"], "ranges": ["10.0.0.0/24"]},
        )
        by_entry = {row["entry"]: row for row in rows}
        self.assertTrue(by_entry["10.0.0.5"]["allowed"])
        self.assertTrue(by_entry["lab-pc_0a1b2c3d4e"]["allowed"])
        # A host inside an authorised range is in scope: the server allows it
        # (scope.decide checks networks, not just targets), so the GUI marking
        # it "blocked" contradicted the server and stopped the operator from
        # acting on a bot they were cleared to command.
        self.assertTrue(by_entry["10.0.0.9"]["allowed"])
        # Outside every range and not a named target: still blocked.
        self.assertFalse(
            bot_rows(["8.8.8.8"], {"targets": [], "ranges": ["10.0.0.0/24"]})[0]["allowed"]
        )

    def test_i2p_entries_are_flagged(self) -> None:
        rows = bot_rows(["gw.b32.i2p"], {"targets": ["gw.b32.i2p"]})
        self.assertTrue(rows[0]["is_i2p"])

    def test_roster_entries_with_ports_are_matched_on_the_host(self) -> None:
        rows = bot_rows(["10.0.0.7:8080"], {"targets": ["10.0.0.7"]})
        self.assertTrue(rows[0]["allowed"])

    def test_matching_is_case_insensitive(self) -> None:
        rows = bot_rows(["GW.B32.I2P"], {"targets": ["gw.b32.i2p"]})
        self.assertTrue(rows[0]["allowed"])

    def test_empty_scope_blocks_everything(self) -> None:
        rows = bot_rows(["10.0.0.5"], {"targets": []})
        self.assertFalse(rows[0]["allowed"])


class HeartbeatStateTests(unittest.TestCase):
    def test_merges_alive_into_rows(self) -> None:
        rows = bot_rows(["10.0.0.5", "10.0.0.9"], {"targets": ["10.0.0.5", "10.0.0.9"]})
        merged = heartbeat_state(rows, {"alive": ["10.0.0.5"], "count": 1})
        states = {row["entry"]: row["state"] for row in merged}
        self.assertEqual(states, {"10.0.0.5": "alive", "10.0.0.9": "down"})

    def test_no_heartbeat_yet_means_idle(self) -> None:
        rows = bot_rows(["10.0.0.5"], {"targets": ["10.0.0.5"]})
        merged = heartbeat_state(rows, None)
        self.assertEqual(merged[0]["state"], "idle")
        self.assertIsNone(merged[0]["alive"])

    def test_row_state_does_not_affect_scope_flag(self) -> None:
        rows = bot_rows(["10.0.0.5"], {"targets": []})
        merged = heartbeat_state(rows, {"alive": ["10.0.0.5"], "count": 1})
        self.assertFalse(merged[0]["allowed"])


class ScopeWarningsTests(unittest.TestCase):
    def test_unloaded_scope_warns_and_returns(self) -> None:
        warnings = scope_warnings({"loaded": False, "error": "no scope file"})
        self.assertEqual(len(warnings), 1)
        self.assertIn("no scope file", warnings[0])

    def test_loaded_scope_produces_no_warnings(self) -> None:
        self.assertEqual(
            scope_warnings(
                {
                    "loaded": True,
                    "engagement": {"id": "X"},
                    "enforced": True,
                    "targets": ["10.0.0.5"],
                    "ranges": [],
                }
            ),
            [],
        )

    def test_expired_engagement_warns(self) -> None:
        warnings = scope_warnings(
            {
                "loaded": True,
                "engagement": {"id": "X", "expired": True, "expires": "2020-01-01"},
                "targets": ["10.0.0.5"],
                "ranges": [],
            }
        )
        self.assertTrue(any("expired" in w for w in warnings))

    def test_enforced_but_empty_scope_warns(self) -> None:
        warnings = scope_warnings(
            {
                "loaded": True,
                "enforced": True,
                "targets": [],
                "ranges": [],
                "engagement": {"id": "X"},
            }
        )
        self.assertTrue(any("authorises no targets" in w for w in warnings))


class TokenSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.saved = dict(__import__("os").environ)

    def tearDown(self) -> None:
        __import__("os").environ.clear()
        __import__("os").environ.update(self.saved)

    def test_reports_the_source_without_the_value(self) -> None:
        import os

        os.environ.pop("C2_TOKEN_FILE", None)
        os.environ["C2_TOKEN"] = "super-secret"
        self.assertEqual(token_source(), "C2_TOKEN")
        self.assertNotIn("super-secret", token_source())

        os.environ.pop("C2_TOKEN", None)
        os.environ["C2_TOKEN_FILE"] = "/tmp/token"
        self.assertEqual(token_source(), "C2_TOKEN_FILE")

        os.environ.pop("C2_TOKEN_FILE", None)
        self.assertEqual(token_source(), "none")


class EntryPointTests(unittest.TestCase):
    def test_display_check_fails_closed(self) -> None:
        import os

        from i2cncit import gui

        saved = os.environ.pop("DISPLAY", None)
        try:
            with self.assertRaises(SystemExit):
                gui.require_display()
        finally:
            if saved is not None:
                os.environ["DISPLAY"] = saved

    def test_display_check_passes_when_set(self) -> None:
        import os

        from i2cncit import gui

        saved = os.environ.get("DISPLAY")
        os.environ["DISPLAY"] = ":0"
        try:
            gui.require_display()  # must not raise
        finally:
            if saved is None:
                os.environ.pop("DISPLAY", None)
            else:
                os.environ["DISPLAY"] = saved

    def test_parser_defaults_to_operator_mode(self) -> None:
        from i2cncit.gui import build_parser

        parser = build_parser()
        args = parser.parse_args([])
        self.assertFalse(args.readonly)
        self.assertEqual(args.refresh, 10)

        args = parser.parse_args(["--readonly", "--refresh", "30"])
        self.assertTrue(args.readonly)
        self.assertEqual(args.refresh, 30)


if __name__ == "__main__":
    unittest.main()
