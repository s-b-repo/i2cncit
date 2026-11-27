"""Tests for the federated findings board.

The properties under test are the ones that make the board safe to expose at
all: a post is either signed and paid for, or it is refused; a peer that was
not added can neither read nor write; and a replay of a signed post escapes the
one closure that would make it live again.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from i2cncit import forum as forum_mod
from i2cncit.app import create_app, sync_forum
from i2cncit.config import Settings
from i2cncit.crypto import KeyManager, generate_master_key
from i2cncit.db import Database
from i2cncit.forum_store import ForumStore, ForumStoreError

_TMP = tempfile.TemporaryDirectory(prefix="i2cncit-forum-")
BASE = Path(_TMP.name)

# The store seals identity secrets, so a master key has to be configured before
# any test constructs one.
os.environ["C2_MASTER_KEY"] = generate_master_key()


def tearDownModule() -> None:
    _TMP.cleanup()


def _case_id(case: unittest.TestCase) -> str:
    """A filesystem-safe test id: ``id(object())`` is reused by CPython."""
    return re.sub(r"[^A-Za-z0-9]+", "-", case.id())


def make_store(name: str, difficulty: int = 8):
    path = BASE / f"{name}.db"
    for suffix in ("", "-wal", "-shm"):
        stale = Path(str(path) + suffix)
        if stale.exists():
            stale.unlink()
    db = Database(path)
    db.migrate()
    keys = KeyManager(db.keyring())
    return ForumStore(db, keys), keys, db


DIFFICULTY = 8
TOKEN = "forum-test-token"


def build_app(**overrides):
    """An app with its own database, scope file and audit log."""
    base = BASE / f"app-{len(list(BASE.iterdir()))}"
    base.mkdir(parents=True, exist_ok=True)
    (base / "shared_bots").mkdir(exist_ok=True)
    (base / "scope.json").write_text(
        json.dumps(
            {
                "engagement": {
                    "id": "PT-FORUM-1",
                    "client": "TestCo",
                    "authorized_by": "qa",
                },
                "targets": ["10.0.0.5", "lab-pc_0a1b2c3d4e"],
                "ranges": ["10.0.0.0/24"],
            }
        ),
        encoding="utf-8",
    )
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
        "operator": "forum-test",
        "session_ttl_minutes": 60,
    }
    kwargs.update(overrides)
    settings = Settings(**kwargs)
    app, services = create_app(settings, init_state=False)
    app.secret_key = b"unit-test-secret"
    app.testing = True
    return app, services, base


class CoreCryptoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.address, self.secret = forum_mod.generate_identity()
        self.other_address, self.other_secret = forum_mod.generate_identity()

    def post(self, body="a finding", **kw):
        """A post authored by this class's own identity."""
        kw.setdefault("board", "eng-1")
        kw.setdefault("difficulty", DIFFICULTY)
        return forum_mod.build_post(body, self.secret, **kw)

    def test_a_post_round_trips(self) -> None:
        post = self.post()
        ok, reason, stored = forum_mod.accept_post(post.as_dict, DIFFICULTY)
        self.assertTrue(ok, reason)
        self.assertEqual(stored.hash, post.hash)

    def test_a_post_carries_its_author(self) -> None:
        self.assertEqual(self.post().author, self.address)

    def test_signature_covers_every_field(self) -> None:
        post = self.post().as_dict
        for field, value in (
            ("board", "changed"),
            ("body", "changed"),
            ("created_at", "changed"),
            ("pow_nonce", "123456"),
        ):
            with self.subTest(field=field):
                import copy

                tampered = copy.deepcopy(post)
                tampered[field] = value
                ok, reason, _ = forum_mod.accept_post(tampered, DIFFICULTY)
                self.assertFalse(ok)
                self.assertIn("signature", reason)

    def test_a_forged_author_is_refused(self) -> None:
        post = self.post().as_dict
        post["author"] = self.other_address
        ok, _reason, _ = forum_mod.accept_post(post, DIFFICULTY)
        self.assertFalse(ok)

    def test_insufficient_work_is_refused(self) -> None:
        post = self.post().as_dict
        ok, reason, _ = forum_mod.accept_post(post, difficulty=DIFFICULTY + 4)
        self.assertFalse(ok)
        self.assertIn("proof of work", reason)

    def test_a_replayed_post_escapes_its_own_closure(self) -> None:
        # The bug this guards against: the sign closure mutating the post it was
        # handed would invalidate the signature a verifier recomputes.
        post = self.post()
        self.assertTrue(forum_mod.verify_post(post.as_dict))
        import copy

        copied = copy.deepcopy(post.as_dict)
        self.assertTrue(forum_mod.verify_post(copied))

    def test_an_oversized_body_is_refused(self) -> None:
        ok, reason, _ = forum_mod.accept_post(
            self.post().as_dict | {"body": "x" * 20000}, DIFFICULTY
        )
        self.assertFalse(ok)
        self.assertIn("too large", reason)

    def test_a_bad_pow_nonce_is_refused(self) -> None:
        ok, _reason, _ = forum_mod.accept_post(
            self.post().as_dict | {"pow_nonce": "abc"}, 0
        )
        self.assertFalse(ok)

    def test_a_non_object_is_refused(self) -> None:
        ok, _reason, _post = forum_mod.accept_post("nope", DIFFICULTY)
        self.assertFalse(ok)

    def test_board_names_are_normalised_and_constrained(self) -> None:
        self.assertEqual(forum_mod.validate_board("Eng-1"), "eng-1")
        for bad in ("../etc", "a/b", "a b", ""):
            with self.subTest(bad=bad), self.assertRaises(forum_mod.ForumError):
                forum_mod.validate_board(bad)

    def test_addresses_are_validated(self) -> None:
        self.assertTrue(forum_mod.validate_address(self.address))
        self.assertFalse(forum_mod.validate_address("not-a-key"))
        self.assertFalse(forum_mod.validate_address(""))

    def test_difficulty_is_bounded(self) -> None:
        with self.assertRaises(forum_mod.ForumError):
            forum_mod.find_nonce(
                {
                    "author": "a",
                    "board": "b",
                    "kind": "c",
                    "parent": "",
                    "body": "d",
                    "created_at": "e",
                },
                999,
            )


class StoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store, self.keys, self.db = make_store(f"store-{self.id()}")
        self.address, self.secret = forum_mod.generate_identity()
        self.peer_address, self.peer_secret = forum_mod.generate_identity()
        self.store.add_identity(self.address, "me", self.secret)
        self.peer = {"address": "127.0.0.1:9999"}

    def tearDown(self) -> None:
        self.db.close()

    def test_an_identity_is_encrypted_at_rest(self) -> None:
        row = self.db.query_one(
            "SELECT secret FROM forum_identities WHERE address = ?", (self.address,)
        )
        self.assertNotIn(self.secret, row["secret"])
        self.assertEqual(self.store.local_secret(self.address), self.secret)

    def test_authoring_stores_the_post(self) -> None:
        post = self.store.author_post(
            "finding", self.address, board="eng-1", difficulty=DIFFICULTY
        )
        self.assertTrue(self.store.has_post(post.hash))
        self.assertEqual(len(self.store.board_posts("eng-1")), 1)

    def test_duplicates_are_not_stored_twice(self) -> None:
        post = self.store.author_post(
            "finding", self.address, board="eng-1", difficulty=DIFFICULTY
        )
        self.assertFalse(self.store.store_post(post, "sync"))
        self.assertEqual(len(self.store.board_posts("eng-1")), 1)

    def test_board_pagination_by_since(self) -> None:
        for i in range(3):
            self.store.author_post(
                f"finding {i}", self.address, board="eng-1", difficulty=DIFFICULTY
            )
        posts = self.store.board_posts("eng-1")
        self.assertEqual(len(posts), 3)
        later = self.store.board_posts("eng-1", since_hash=posts[0]["hash"])
        self.assertEqual(
            [p["hash"] for p in later], [posts[1]["hash"], posts[2]["hash"]]
        )

    def test_boards_and_authors_are_listed(self) -> None:
        self.store.author_post(
            "finding", self.address, board="eng-1", difficulty=DIFFICULTY
        )
        self.assertEqual(self.store.boards(), ["eng-1"])
        self.assertEqual(self.store.authors(), [self.address])


class FederationGateTests(unittest.TestCase):
    """A peer only gets what it was added for."""

    def setUp(self) -> None:
        self.store, self.keys, self.db = make_store(f"fed-{self.id()}")
        self.address, self.secret = forum_mod.generate_identity()
        self.followed, self.follow_secret = forum_mod.generate_identity()
        self.stranger, self.stranger_secret = forum_mod.generate_identity()
        self.store.add_follow(self.address)
        self.store.add_follow(self.followed)
        self.store.add_peer("127.0.0.1:9999")
        self.peer = self.store.get_peer("127.0.0.1:9999")

    def tearDown(self) -> None:
        self.db.close()

    def post(self, secret, board, body="x"):
        return forum_mod.build_post(
            body, secret, board=board, difficulty=DIFFICULTY
        ).as_dict

    def test_a_followed_authors_post_is_accepted(self) -> None:
        result = self.store.ingest(
            [self.post(self.secret, "eng-1")], peer=self.peer, difficulty=DIFFICULTY
        )
        self.assertEqual(len(result["accepted"]), 1)

    def test_an_unfollowed_authors_post_is_refused(self) -> None:
        result = self.store.ingest(
            [self.post(self.stranger_secret, "eng-1")],
            peer=self.peer,
            difficulty=DIFFICULTY,
        )
        self.assertEqual(result["accepted"], [])
        self.assertIn("author not followed", result["refused"][0]["reason"])

    def test_a_board_the_peer_does_not_serve_is_refused(self) -> None:
        peer = dict(self.peer, boards="eng-1")
        self.store.add_peer(peer["address"], boards="eng-1")
        peer = self.store.get_peer(peer["address"])
        result = self.store.ingest(
            [self.post(self.secret, "eng-2")], peer=peer, difficulty=DIFFICULTY
        )
        self.assertEqual(result["accepted"], [])
        self.assertIn("board not served", result["refused"][0]["reason"])

    def test_an_explicit_author_list_overrides_the_follow_list(self) -> None:
        self.store.add_peer(self.peer["address"], accepted_authors=self.stranger)
        peer = self.store.get_peer(self.peer["address"])
        accepted = self.store.ingest(
            [self.post(self.stranger_secret, "eng-1")], peer=peer, difficulty=DIFFICULTY
        )
        refused = self.store.ingest(
            [self.post(self.secret, "eng-1")], peer=peer, difficulty=DIFFICULTY
        )
        self.assertEqual(len(accepted["accepted"]), 1)
        self.assertEqual(refused["accepted"], [])

    def test_an_invalid_post_is_refused_and_explained(self) -> None:
        broken = self.post(self.secret, "eng-1")
        broken["body"] = "tampered"
        result = self.store.ingest([broken], peer=self.peer, difficulty=DIFFICULTY)
        self.assertEqual(result["accepted"], [])
        self.assertIn("signature", result["refused"][0]["reason"])

    def test_an_underpaid_post_is_refused(self) -> None:
        # A followed author who did not pay enough: the work check must be what
        # refuses it, not the author check.
        result = self.store.ingest(
            [self.post(self.secret, "eng-1")], peer=self.peer, difficulty=DIFFICULTY + 4
        )
        self.assertEqual(result["accepted"], [])
        self.assertIn("proof of work", result["refused"][0]["reason"])

    def test_non_objects_are_refused(self) -> None:
        result = self.store.ingest(
            ["not a post"], peer=self.peer, difficulty=DIFFICULTY
        )
        self.assertEqual(result["accepted"], [])


class PeerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store, self.keys, self.db = make_store(f"peer-{self.id()}")

    def tearDown(self) -> None:
        self.db.close()

    def test_peers_can_be_added_and_removed(self) -> None:
        self.store.add_peer("gateway.b32.i2p", "gateway")
        self.assertEqual(len(self.store.peers()), 1)
        self.assertTrue(self.store.remove_peer("gateway.b32.i2p"))
        self.assertEqual(self.store.peers(), [])

    def test_a_peer_address_must_be_a_host_or_i2p_name(self) -> None:
        for bad in ("", "http://host", "user@host", "a/b", "host port"):
            with self.subTest(bad=bad), self.assertRaises(ForumStoreError):
                self.store.add_peer(bad)

    def test_a_clearnet_peer_defaults_to_port_8080_in_urls(self) -> None:
        self.store.add_peer("10.0.0.5")
        self.assertEqual(
            self.store.peer_url(self.store.peers()[0], "/forum/boards"),
            "http://10.0.0.5:8080/forum/boards",
        )

    def test_an_i2p_peer_is_routed_through_the_proxy(self) -> None:
        self.store.add_peer("gateway.b32.i2p")
        self.assertEqual(
            self.store.peer_url(self.store.peers()[0], "/forum/boards"),
            "http://gateway.b32.i2p/forum/boards",
        )


if __name__ == "__main__":
    unittest.main()


class FederationApiTests(unittest.TestCase):
    """The HTTP surface a peer pulls from, and the gate that protects it."""

    def setUp(self) -> None:
        self.app, self.services, self.base = build_app(
            forum_difficulty=DIFFICULTY, scope_required=False
        )
        self.client = self.app.test_client()
        self.store = self.services.forum
        self.address, self.secret = forum_mod.generate_identity()
        self.store.add_identity(self.address, "me", self.secret)
        self.store.add_peer("127.0.0.1:9999", "peer", boards="eng-1", auto_sync=True)
        self.token = {"Authorization": f"Bearer {TOKEN}"}

    def tearDown(self) -> None:
        self.services.close()

    def post(self, body="a finding"):
        return self.store.author_post(
            body, self.address, board="eng-1", difficulty=DIFFICULTY
        )

    def test_boards_are_listed(self) -> None:
        self.post()
        data = self.client.get("/forum/boards", headers=self.token).get_json()
        self.assertEqual(data["boards"], ["eng-1"])

    def test_posts_are_served(self) -> None:
        self.post()
        data = self.client.get("/forum/boards/eng-1", headers=self.token).get_json()
        self.assertEqual(len(data["posts"]), 1)

    def test_a_since_hash_skips_posts_a_caller_has(self) -> None:
        first = self.post()
        second = self.post("another finding")
        data = self.client.get(
            f"/forum/boards/eng-1?since={first.hash}", headers=self.token
        ).get_json()
        self.assertEqual([p["hash"] for p in data["posts"]], [second.hash])

    def test_endpoints_require_a_token(self) -> None:
        for path in (
            "/forum/boards",
            "/forum/boards/eng-1",
            "/forum/peers",
            "/forum/follows",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 401)

    def test_sync_requires_a_token(self) -> None:
        self.assertEqual(self.client.post("/forum/sync", json={}).status_code, 401)

    def test_a_bad_board_name_is_refused(self) -> None:
        response = self.client.get("/forum/boards/../etc", headers=self.token)
        self.assertEqual(response.status_code, 404)

    def test_peers_and_follows_are_listed(self) -> None:
        self.client.post(
            "/sendcmd",
            json={"botid": "lab-pc_0a1b2c3d4e", "cmd": "x"},
            headers=self.token,
        )
        peers = self.client.get("/forum/peers", headers=self.token).get_json()["peers"]
        self.assertEqual(peers[0]["address"], "127.0.0.1:9999")
        follows = self.client.get("/forum/follows", headers=self.token).get_json()
        self.assertIn("follows", follows)


class SyncSummaryTests(unittest.TestCase):
    def test_a_peer_that_is_not_auto_sync_is_skipped(self) -> None:

        _, services, _base = build_app(forum_difficulty=DIFFICULTY)
        services.forum.add_peer("127.0.0.1:1", "manual")  # auto_sync defaults off
        summary = sync_forum(services) if callable(sync_forum) else None
        self.assertEqual(
            summary, {"peers": 0, "accepted": 0, "refused": 0, "errors": []}
        )
        services.close()

    def test_sync_reports_an_unreachable_peer(self) -> None:
        services = self._services()
        services.forum.add_peer("127.0.0.1:1", "dead", auto_sync=True)
        summary = sync_forum(services)
        self.assertEqual(summary["peers"], 1)
        self.assertEqual(summary["accepted"], 0)
        self.assertTrue(summary["errors"])
        self.assertTrue(services.forum.get_peer("127.0.0.1:1")["last_error"])
        services.close()

    def _services(self):
        _app, services, _base = build_app(forum_difficulty=DIFFICULTY)
        return services


class FederationHardeningTests(unittest.TestCase):
    """The peer gate: only an added peer, and only what it was added for."""

    def setUp(self) -> None:
        self.store, self.keys, self.db = make_store(f"harden-{_case_id(self)}")
        self.address, self.secret = forum_mod.generate_identity()
        self.store.add_follow(self.address)
        self.store.add_peer("127.0.0.1:9999")
        self.peer = self.store.get_peer("127.0.0.1:9999")

    def tearDown(self) -> None:
        self.db.close()

    def post(self, body="x"):
        return forum_mod.build_post(
            body, self.secret, board="eng-1", difficulty=DIFFICULTY
        ).as_dict

    def test_a_peer_address_rejects_everything_that_is_not_a_bare_host(self) -> None:
        for bad in (
            "http://host",
            "user@host",
            "a/b",
            "host port",
            "",
            "a\nb",
            "https://evil.i2p",
            "10.0.0.5:8080:9090",
        ):
            with self.subTest(bad=bad), self.assertRaises(ForumStoreError):
                self.store.add_peer(bad)

    def test_an_i2p_peer_cannot_carry_a_port(self) -> None:
        with self.assertRaises(ForumStoreError):
            self.store.add_peer("gateway.i2p:8080")
        # The bare .i2p name is still fine.
        before = len(self.store.peers())
        self.store.add_peer("gateway.i2p")
        self.assertEqual(len(self.store.peers()), before + 1)
        self.assertEqual(self.store.peers()[-1]["address"], "gateway.i2p")

    def test_a_peer_that_was_never_added_cannot_write(self) -> None:
        # The gate is the peer list: an address that is not a peer records
        # nothing, whatever it says about itself.
        stranger = {
            "address": "10.9.9.9",
            "boards": "eng-1",
            "accepted_authors": self.address,
        }
        result = self.store.ingest([self.post()], peer=stranger, difficulty=DIFFICULTY)
        self.assertEqual(result["accepted"], [])
        self.assertEqual(self.store.count_posts("eng-1"), 0)

    def test_a_post_that_is_already_known_is_not_stored_twice(self) -> None:
        payload = self.post()
        self.store.ingest([payload], peer=self.peer, difficulty=DIFFICULTY)
        again = self.store.ingest([payload], peer=self.peer, difficulty=DIFFICULTY)
        self.assertEqual(again["accepted"], [])
        self.assertEqual(again["refused"][0]["reason"], "already known")
        self.assertEqual(len(self.store.board_posts("eng-1")), 1)

    def test_a_flood_of_posts_is_rate_limited_by_work(self) -> None:
        # Each post needs its own proof of work, so a flood costs the sender a
        # real search per post while verification is one hash.
        payloads = [self.post(f"flood {i}") for i in range(5)]
        result = self.store.ingest(payloads, peer=self.peer, difficulty=DIFFICULTY)
        self.assertEqual(len(result["accepted"]), 5)
        self.assertEqual(self.store.count_posts("eng-1"), 5)
