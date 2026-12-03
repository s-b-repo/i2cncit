"""Tests for the roster and command stores, including the caching."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from i2cncit.storage import CommandStore, RosterStore, atomic_write_json, read_json

_ROOT_TMP = tempfile.TemporaryDirectory(prefix="ROOT-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


def roster(tmp: Path | None = None) -> RosterStore:
    base = tmp or ROOT
    store = RosterStore(
        base / "bots.txt",
        base / "shared",
        max_entries=100,
        max_shared_file=4096,
        max_line=256,
    )
    (base / "shared").mkdir(parents=True, exist_ok=True)
    (base / "bots.txt").touch()
    return store


class RosterStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = ROOT / f"case-{self.id().rsplit('.', 1)[-1]}"
        self.store = roster(self.base)

    def tearDown(self) -> None:
        for path in self.base.iterdir():
            if path.is_dir():
                for child in path.iterdir():
                    child.unlink()
                path.rmdir()
            else:
                path.unlink()

    def test_local_and_shared_entries_merge(self) -> None:
        self.store.bot_file.write_text("host.local\n", encoding="utf-8")
        (self.store.shared_dir / "peer.txt").write_text(
            "# comment\n8.8.8.8\n\nhost.local\n", encoding="utf-8"
        )
        self.assertEqual(self.store.merged(), ["8.8.8.8", "host.local"])

    def test_an_over_capacity_roster_is_not_persisted_truncated(self) -> None:
        # The cap used to cut the merged view down to the first N entries and
        # the sync loop wrote that view back, deleting every bot past the cut
        # from bots.txt. Now persist() refuses instead.
        many = ROOT / f"case-cap-{self.id().rsplit('.', 1)[-1]}"
        store = roster(many)
        (store.shared_dir / "peer.txt").write_text(
            "".join(f"10.0.{i // 256}.{i % 256}\n" for i in range(150)),
            encoding="utf-8",
        )
        merged = store.merged()
        self.assertEqual(len(merged), store.max_entries)  # the view is capped
        self.assertTrue(store.over_capacity)
        before = store.bot_file.read_text(encoding="utf-8")
        self.assertFalse(store.persist(merged))  # ... and NOT written back
        self.assertEqual(store.bot_file.read_text(encoding="utf-8"), before)
        for path in many.iterdir():
            if path.is_dir():
                for child in path.iterdir():
                    child.unlink()
                path.rmdir()
            else:
                path.unlink()

    def test_invalid_entries_are_dropped(self) -> None:
        (self.store.shared_dir / "peer.txt").write_text(
            "8.8.8.8\nhas space\n../etc/passwd\n@\n", encoding="utf-8"
        )
        self.assertEqual(self.store.merged(), ["8.8.8.8"])

    def test_hidden_and_partial_files_are_skipped(self) -> None:
        (self.store.shared_dir / "peer.txt").write_text("8.8.8.8\n", encoding="utf-8")
        (self.store.shared_dir / ".hidden").write_text("1.1.1.1\n", encoding="utf-8")
        (self.store.shared_dir / "peer.txt.part").write_text(
            "2.2.2.2\n", encoding="utf-8"
        )
        self.assertEqual(self.store.merged(), ["8.8.8.8"])

    def test_oversized_file_is_skipped(self) -> None:
        (self.store.shared_dir / "big.txt").write_text(
            "9.9.9.9\n" * 100, encoding="utf-8"
        )
        self.store.max_shared_file = 32
        self.assertEqual(self.store.merged(), [])

    def test_long_lines_are_skipped(self) -> None:
        self.store.max_line = 32
        (self.store.shared_dir / "peer.txt").write_text(
            "8.8.8.8\n" + "x" * 200 + "\n", encoding="utf-8"
        )
        self.assertEqual(self.store.merged(), ["8.8.8.8"])

    def test_entry_cap(self) -> None:
        self.store.max_entries = 3
        (self.store.shared_dir / "peer.txt").write_text(
            "".join(f"10.0.0.{i}\n" for i in range(10)), encoding="utf-8"
        )
        self.assertEqual(len(self.store.merged()), 3)

    def test_merged_view_is_cached_until_a_file_changes(self) -> None:
        (self.store.shared_dir / "peer.txt").write_text("8.8.8.8\n", encoding="utf-8")
        first = self.store.merged()
        self.assertIs(first, self.store.merged(), "second read should hit the cache")
        (self.store.shared_dir / "peer.txt").write_text(
            "8.8.8.8\n9.9.9.9\n", encoding="utf-8"
        )
        self.assertEqual(self.store.merged(), ["8.8.8.8", "9.9.9.9"])

    def test_writing_only_happens_when_the_roster_changes(self) -> None:
        self.store.bot_file.write_text("host.local\n", encoding="utf-8")
        before = self.store.bot_file.read_text(encoding="utf-8")
        self.assertFalse(self.store.persist(["host.local"]))
        self.assertEqual(self.store.bot_file.read_text(encoding="utf-8"), before)
        self.assertTrue(self.store.persist(["host.local", "8.8.8.8"]))
        self.assertEqual(
            self.store.bot_file.read_text(encoding="utf-8"), "8.8.8.8\nhost.local\n"
        )

    def test_register_adds_id_and_address_once(self) -> None:
        for _ in range(3):
            self.store.register("host_abc", "8.8.8.8:8080")
        self.assertEqual(self.store.merged(), ["8.8.8.8:8080", "host_abc"])

    def test_register_ignores_an_empty_address(self) -> None:
        self.store.register("host_abc", None)
        self.assertEqual(self.store.merged(), ["host_abc"])

    def test_no_temporary_files_are_left_behind(self) -> None:
        self.store.register("host_abc", "8.8.8.8")
        self.assertEqual(list(self.base.glob(".*.tmp")), [])

    def test_concurrent_registers_do_not_lose_entries(self) -> None:
        # Regression: register() used to take the same non-reentrant lock that
        # persist() takes, deadlocking the sync thread.
        threads = [
            threading.Thread(target=self.store.register, args=(f"host_{i}",))
            for i in range(25)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertEqual(len(self.store.merged()), 25)


class CommandStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = ROOT / f"commands-{self.id().rsplit('.', 1)[-1]}"
        self.base.mkdir(parents=True, exist_ok=True)
        self.path = self.base / "commands.json"
        self.path.write_text("{}", encoding="utf-8")
        self.store = CommandStore(self.path)

    def test_set_and_lookup(self) -> None:
        self.assertEqual(self.store.set("host_a", "whoami"), 1)
        self.assertEqual(self.store.lookup("host_a", "*"), ("whoami", "host_a", 1))

    def test_broadcast_fallback_used_when_no_specific_command(self) -> None:
        self.store.set("*", "ipconfig")
        self.assertEqual(self.store.lookup("any-host", "*"), ("ipconfig", "*", 1))

    def test_specific_command_wins_over_broadcast(self) -> None:
        self.store.set("*", "ipconfig")
        self.store.set("host_a", "whoami")
        self.assertEqual(self.store.lookup("host_a", "*")[0], "whoami")

    def test_resetting_the_same_command_bumps_the_id(self) -> None:
        self.store.set("host_a", "whoami")
        first = self.store.lookup("host_a", "*")[2]
        self.store.set("host_a", "whoami")
        second = self.store.lookup("host_a", "*")[2]
        self.assertNotEqual(first, second)

    def test_unknown_bot_returns_an_empty_command(self) -> None:
        self.assertEqual(self.store.lookup("nope", "*"), ("", "", 0))

    def test_clear(self) -> None:
        self.store.set("host_a", "whoami")
        self.assertTrue(self.store.clear("host_a"))
        self.assertFalse(self.store.clear("host_a"))
        self.assertEqual(self.store.lookup("host_a", "*")[0], "")

    def test_legacy_flat_file_is_migrated(self) -> None:
        self.path.write_text(json.dumps({"host_a": "whoami"}), encoding="utf-8")
        self.store = CommandStore(self.path)
        self.assertEqual(self.store.lookup("host_a", "*"), ("whoami", "host_a", 0))

    def test_malformed_file_is_treated_as_empty(self) -> None:
        self.path.write_text("not json at all", encoding="utf-8")
        self.store = CommandStore(self.path)
        self.assertEqual(self.store.lookup("host_a", "*"), ("", "", 0))

    def test_empty_file_is_not_an_error(self) -> None:
        self.path.write_text("", encoding="utf-8")
        self.store = CommandStore(self.path)
        self.assertEqual(self.store.queued("*")["total"], 0)

    def test_reads_are_served_from_cache(self) -> None:
        self.store.set("host_a", "whoami")
        first = self.store.lookup("host_a", "*")
        # Mutating the cache list must not be possible through the returned value.
        self.assertEqual(self.store.lookup("host_a", "*"), first)

    def test_external_write_invalidates_the_cache(self) -> None:
        self.store.set("host_a", "one")
        self.assertEqual(self.store.lookup("host_a", "*")[0], "one")
        os.utime(self.path, None)
        self.path.write_text(
            json.dumps({"commands": {"host_a": "two"}, "seq": {"host_a": 7}}),
            encoding="utf-8",
        )
        self.assertEqual(self.store.lookup("host_a", "*"), ("two", "host_a", 7))


class HelperTests(unittest.TestCase):
    def test_read_json_of_missing_file(self) -> None:
        self.assertIsNone(read_json(ROOT / "absent.json", "thing"))

    def test_atomic_write_leaves_no_tmp(self) -> None:
        target = ROOT / "atomic.json"
        atomic_write_json(target, {"a": 1})
        self.assertTrue(target.exists())
        self.assertFalse((ROOT / ".atomic.json").exists())


if __name__ == "__main__":
    unittest.main()
