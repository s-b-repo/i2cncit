"""Tests for engagement scope enforcement."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from i2cncit.scope import EngagementScope

_ROOT_TMP = tempfile.TemporaryDirectory(prefix="ROOT-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


def write(name: str, payload) -> Path:
    path = ROOT / name
    path.write_text(
        json.dumps(payload) if not isinstance(payload, str) else payload,
        encoding="utf-8",
    )
    return path


def scope(
    payload=None, *, required: bool = True, name: str = "scope.json"
) -> EngagementScope:
    return EngagementScope(
        write(name, payload) if payload is not None else None, required=required
    )


class ScopeFileTests(unittest.TestCase):
    def test_valid_scope_loads(self) -> None:
        instance = scope(
            {
                "engagement": {"id": "PT-1", "client": "Acme", "authorized_by": "jane"},
                "targets": ["10.0.0.5", "edge.acme.example.com"],
                "ranges": ["10.0.0.0/24"],
            }
        )
        self.assertTrue(instance.loaded())
        self.assertTrue(instance.is_allowed("10.0.0.5"))
        self.assertTrue(instance.is_allowed("10.0.0.99"))
        self.assertTrue(instance.is_allowed("edge.acme.example.com"))
        self.assertFalse(instance.is_allowed("10.0.1.5"))
        self.assertFalse(instance.is_allowed("evil.example.com"))

    def test_entries_may_carry_a_port(self) -> None:
        instance = scope({"targets": ["10.0.0.5"], "ranges": ["10.0.0.0/24"]})
        self.assertTrue(instance.is_allowed("10.0.0.5:8080"))
        self.assertTrue(instance.is_allowed("10.0.0.5:80"))

    def test_i2p_targets_are_matched_exactly(self) -> None:
        instance = scope({"targets": ["gateway.b32.i2p"], "ranges": []})
        self.assertTrue(instance.is_allowed("gateway.b32.i2p"))
        self.assertFalse(instance.is_allowed("other.b32.i2p"))

    def test_ipv6_ranges(self) -> None:
        instance = scope({"targets": [], "ranges": ["2001:db8::/32"]})
        self.assertTrue(instance.is_allowed("2001:db8::1"))
        self.assertFalse(instance.is_allowed("2001:db9::1"))

    def test_expired_engagement_is_reported(self) -> None:
        instance = scope(
            {
                "engagement": {"id": "PT-1", "expires": "2020-01-01"},
                "targets": ["10.0.0.5"],
                "ranges": [],
            }
        )
        engagement = instance.engagement()
        self.assertTrue(engagement.expired())
        self.assertIn("expired", instance.describe()["engagement"] or {})

    def test_expired_engagement_authorises_nothing(self) -> None:
        instance = scope(
            {
                "engagement": {"id": "PT-1", "expires": "2020-01-01"},
                "targets": ["10.0.0.5"],
                "ranges": ["10.0.0.0/24"],
            }
        )
        self.assertTrue(instance.loaded())
        self.assertFalse(instance.is_allowed("10.0.0.5"))
        self.assertFalse(instance.is_allowed("10.0.0.9"))
        decision = instance.decide("10.0.0.5")
        self.assertTrue(decision.denied)
        self.assertIn("expired", decision.reason)

    def test_engagement_still_valid_keeps_working(self) -> None:
        instance = scope(
            {
                "engagement": {"id": "PT-1", "expires": "2999-01-01"},
                "targets": ["10.0.0.5"],
                "ranges": [],
            }
        )
        self.assertTrue(instance.is_allowed("10.0.0.5"))

    def test_engagement_without_expiry_keeps_working(self) -> None:
        instance = scope(
            {
                "engagement": {"id": "PT-1"},
                "targets": ["10.0.0.5"],
                "ranges": [],
            }
        )
        self.assertIsNone(instance.engagement().expires)
        self.assertTrue(instance.is_allowed("10.0.0.5"))

    def test_describe_lists_targets_and_ranges(self) -> None:
        instance = scope({"targets": ["10.0.0.5"], "ranges": ["10.0.0.0/24"]})
        described = instance.describe()
        self.assertEqual(described["targets"], ["10.0.0.5"])
        self.assertEqual(described["ranges"], ["10.0.0.0/24"])
        self.assertTrue(described["loaded"])


class ScopeFailureModes(unittest.TestCase):
    def test_missing_scope_file_fails_closed(self) -> None:
        instance = EngagementScope(ROOT / "absent.json", required=True)
        self.assertFalse(instance.loaded())
        self.assertFalse(instance.is_allowed("10.0.0.5"))
        self.assertIn("no scope file", instance.error)

    def test_missing_scope_file_fails_open_only_when_not_required(self) -> None:
        instance = EngagementScope(ROOT / "absent.json", required=False)
        self.assertTrue(instance.is_allowed("10.0.0.5"))

    def test_malformed_scope_fails_closed_with_a_reason(self) -> None:
        instance = scope("this is not json")
        self.assertFalse(instance.loaded())
        self.assertIn("not valid JSON", instance.error)

    def test_scope_authorising_nothing_is_refused(self) -> None:
        instance = scope({"targets": [], "ranges": []})
        self.assertFalse(instance.loaded())
        self.assertIn("authorises nothing", instance.error)

    def test_bad_cidr_is_an_error_not_silently_ignored(self) -> None:
        instance = scope({"targets": ["10.0.0.5"], "ranges": ["not-a-cidr"]})
        self.assertFalse(instance.loaded())
        self.assertIn("invalid CIDR", instance.error)

    def test_scope_is_reloaded_when_the_file_changes(self) -> None:
        path = write("reload.json", {"targets": ["10.0.0.5"], "ranges": []})
        instance = EngagementScope(path, required=True)
        self.assertTrue(instance.is_allowed("10.0.0.5"))
        self.assertFalse(instance.is_allowed("10.0.0.6"))
        path.write_text(
            json.dumps({"targets": ["10.0.0.5", "10.0.0.6"], "ranges": []}),
            encoding="utf-8",
        )
        os.utime(path, None)
        self.assertTrue(instance.is_allowed("10.0.0.6"))


class ClassificationTests(unittest.TestCase):
    def test_classify_splits_the_roster(self) -> None:
        instance = scope({"targets": ["10.0.0.5"], "ranges": ["10.0.0.0/24"]})
        allowed, denied = instance.classify(["10.0.0.5", "10.0.1.9", "gateway.i2p"])
        self.assertEqual(allowed, ["10.0.0.5"])
        self.assertEqual(sorted(denied), ["10.0.1.9", "gateway.i2p"])

    def test_decisions_explain_themselves(self) -> None:
        instance = scope({"targets": ["10.0.0.5"], "ranges": ["10.0.0.0/24"]})
        self.assertEqual(instance.decide("10.0.0.5").reason, "named target in scope")
        self.assertEqual(instance.decide("10.0.0.9").reason, "address in scope range")
        self.assertEqual(
            instance.decide("10.1.0.9").reason, "target not in engagement scope"
        )


if __name__ == "__main__":
    unittest.main()
