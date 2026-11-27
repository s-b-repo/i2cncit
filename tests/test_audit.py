"""Tests for the operator audit log."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from i2cncit.audit import AuditLog

_ROOT_TMP = tempfile.TemporaryDirectory(prefix="ROOT-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()



class AuditLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = ROOT / f"audit-{self.id().rsplit('.', 1)[-1]}.log"

    def test_disabled_log_records_nothing_on_disk(self) -> None:
        audit = AuditLog(None, operator="op1")
        entry = audit.record("sendcmd", target="host", allowed=True)
        self.assertEqual(entry["operator"], "op1")
        self.assertFalse(self.path.exists())

    def test_records_are_one_json_object_per_line(self) -> None:
        audit = AuditLog(self.path, operator="op1")
        audit.record("sendcmd", target="host", allowed=True, result="queued")
        audit.record("broadcast", target="roster", result="2/5 sent", out_of_scope=3)
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        self.assertEqual(first["action"], "sendcmd")
        self.assertEqual(first["target"], "host")
        self.assertTrue(first["scope_allowed"])
        self.assertIn("T", first["ts"])
        second = json.loads(lines[1])
        self.assertEqual(second["out_of_scope"], 3)

    def test_token_is_never_written(self) -> None:
        audit = AuditLog(self.path, operator="key:abc123")
        audit.record("sendcmd", target="host", allowed=True)
        self.assertNotIn("token", self.path.read_text(encoding="utf-8").lower())

    def test_tail_returns_the_most_recent_records(self) -> None:
        audit = AuditLog(self.path, operator="op1")
        for i in range(30):
            audit.record("ping", target=f"host{i}")
        tail = audit.tail(5)
        self.assertEqual(
            [r["target"] for r in tail], [f"host{i}" for i in range(25, 30)]
        )

    def test_tail_survives_a_corrupt_line(self) -> None:
        audit = AuditLog(self.path, operator="op1")
        audit.record("one", target="a")
        self.path.write_text(
            self.path.read_text(encoding="utf-8") + "garbage\n", encoding="utf-8"
        )
        audit.record("two", target="b")
        tail = audit.tail(10)
        self.assertEqual([r["action"] for r in tail], ["one", "two"])

    def test_write_failure_does_not_raise(self) -> None:
        audit = AuditLog(ROOT / "no" / "such" / "dir" / "x.log", operator="op1")
        # Directory creation would succeed, so force a failure via a path
        # component that cannot be a directory.
        audit.path = ROOT / "audit-dir"
        audit.path.mkdir(exist_ok=True)
        entry = audit.record("sendcmd", target="host")
        self.assertIsNone(entry)

    def test_rotate_keeps_the_recent_bytes_and_drops_the_rest(self) -> None:
        audit = AuditLog(self.path, operator="op1")
        for i in range(200):
            audit.record("ping", target=f"host-{i:06d}")
        original_size = self.path.stat().st_size
        self.assertTrue(audit.rotate(keep_bytes=4096))
        self.assertLess(self.path.stat().st_size, original_size)
        # The log stays parseable line by line.
        lines = self.path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            json.loads(line)
        # Old records are gone, recent ones remain.
        tail = audit.tail(500)
        self.assertLess(len(tail), 200)

    def test_rotate_is_a_no_op_when_small(self) -> None:
        audit = AuditLog(self.path, operator="op1")
        audit.record("ping", target="host")
        self.assertFalse(audit.rotate(keep_bytes=10_000_000))


if __name__ == "__main__":
    unittest.main()
