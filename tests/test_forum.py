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
import threading
import unittest
from pathlib import Path

from werkzeug.serving import make_server

from i2cncit import forum as forum_mod
from i2cncit.app import create_app
from i2cncit.config import Settings
from i2cncit.crypto import KeyManager, generate_master_key
from i2cncit.db import Database
from i2cncit.forum import generate_identity
from i2cncit.forum_federation import FederationError, sync_peer
from i2cncit.validation import split_host_port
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


# --------------------------------------------------------------------------
# two real servers, so federation is exercised over HTTP
# --------------------------------------------------------------------------

def _fixture_ports(*peers: dict) -> frozenset[int]:
    """Ports the loopback fixtures listen on.

    The federation URL builder now enforces the outbound-URL policy, so the
    test must opt in the same way a lab deployment does
    (C2_ALLOW_PRIVATE_TARGETS=1) and name the peer's own port in
    C2_ALLOWED_PORTS — otherwise every loopback fixture is refused.
    """
    ports = {80, 8080}
    for peer in peers:
        _host, port = split_host_port(str(peer.get("address", "")))
        if port:
            ports.add(port)
    return frozenset(ports)


TOKEN = "federation-test-token"
MASTER = generate_master_key()
DIFFICULTY = 8


def node(name: str, case: unittest.TestCase | None = None):
    """A real server, plus the services behind it, on an ephemeral port.

    The directory is unique per test: sharing it means the second test to run
    sees the first test's posts, peers and follows already in the database.
    """
    suffix = f"-{_case_id(case)}" if case else ""
    base = BASE / f"node-{name}{suffix}"
    base.mkdir(parents=True, exist_ok=True)
    (base / "shared_bots").mkdir(exist_ok=True)
    (base / "scope.json").write_text(
        json.dumps(
            {"engagement": {"id": "PT-FED"}, "targets": ["127.0.0.1"], "ranges": []}
        ),
        encoding="utf-8",
    )
    (base / "bots.txt").touch()
    (base / "commands.json").write_text("{}", encoding="utf-8")
    settings = Settings(
        base_dir=base,
        shared_dir=base / "shared_bots",
        bot_file=base / "bots.txt",
        command_file=base / "commands.json",
        magnet_file=base / "magnet.txt",
        audit_file=None,
        scope_file=base / "scope.json",
        db_file=base / "node.db",
        token=TOKEN,
        operator=f"fed-{name}",
        session_ttl_minutes=60,
        forum_difficulty=DIFFICULTY,
    )
    app, services = create_app(settings, init_state=False)
    server = make_server("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return app, services, server, f"127.0.0.1:{server.server_port}"


class FederationFixture(unittest.TestCase):
    """Two live nodes, and a helper for authoring on the first."""

    def setUp(self) -> None:
        os.environ["C2_MASTER_KEY"] = MASTER
        self.app_a, self.a, self._server_a, self.a_addr = node("a", self)
        self.app_b, self.b, self._server_b, self.b_addr = node("b", self)
        self.address, self.secret = generate_identity()
        self.a.forum.add_identity(self.address, "node-a", self.secret)

    def tearDown(self) -> None:
        self._server_a.shutdown()
        self._server_b.shutdown()
        self.a.close()
        self.b.close()

    def post(self, body: str, board: str = "eng-1"):
        return self.a.forum.author_post(
            body, self.address, board=board, difficulty=DIFFICULTY
        )

    def add_peer(self, **kw):
        self.b.forum.add_peer(self.a_addr, **kw)
        return self.b.forum.get_peer(self.a_addr)

    def sync(self, **kw):
        peer = self.add_peer(**kw)
        return sync_peer(
            self.b.forum,
            peer,
            difficulty=DIFFICULTY,
            i2p_proxy="http://127.0.0.1:4444",
            token=TOKEN,
            allow_private=True,      # loopback fixture, as in a lab deployment
            allowed_ports=_fixture_ports(peer),
        )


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
        # Ask for strictly MORE work than this post actually proves: the fixed
        # 'DIFFICULTY + 4' was flaky, because find_nonce() stops at the first
        # nonce reaching DIFFICULTY and a post can overshoot it by chance
        # (P(>= 4 extra bits) ~ 1/16 per post).
        actual = forum_mod.difficulty_of(post)
        ok, reason, _ = forum_mod.accept_post(post, difficulty=actual + 4)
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
        # refuses it, not the author check. The margin has to be wide enough
        # that the post we solved cannot pass by luck: at DIFFICULTY a post
        # already satisfies D+4 with probability 1/16, which made this test
        # fail roughly one run in sixteen.
        post = self.post(self.secret, "eng-1")
        result = self.store.ingest(
            [post], peer=self.peer, difficulty=DIFFICULTY + 12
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


class TwoNodeSyncTests(FederationFixture):
    """The path that actually runs: one node serves, another pulls."""

    def test_a_post_replicates_to_a_following_node(self) -> None:
        post = self.post("finding: exposed admin panel")
        self.b.forum.add_follow(self.address)
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(summary["refused"], 0)
        stored = self.b.forum.board_posts("eng-1")
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["hash"], post.hash)
        self.assertEqual(stored[0]["author"], self.address)

    def test_a_second_sync_transfers_only_the_new_post(self) -> None:
        self.post("first")
        self.b.forum.add_follow(self.address)
        self.assertEqual(self.sync(boards="eng-1", auto_sync=True)["accepted"], 1)
        self.post("second")
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(
            [p["body"] for p in self.b.forum.board_posts("eng-1")],
            ["first", "second"],
        )

    def test_a_third_sync_finds_nothing_new(self) -> None:
        # The real incremental case: the continuation means a peer that has
        # everything is not sent the archive again.
        self.post("only")
        self.b.forum.add_follow(self.address)
        self.sync(boards="eng-1", auto_sync=True)
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 0)
        self.assertEqual(len(self.b.forum.board_posts("eng-1")), 1)

    def test_a_node_without_the_follow_refuses_the_post(self) -> None:
        self.post("an unsolicited finding")
        self.b.forum.add_peer(self.a_addr, boards="eng-1", auto_sync=True)
        peer = self.b.forum.get_peer(self.a_addr)
        summary = sync_peer(
            self.b.forum,
            peer,
            difficulty=DIFFICULTY,
            i2p_proxy="http://127.0.0.1:4444",
            token=TOKEN,
            allow_private=True,      # loopback fixture, as in a lab deployment
            allowed_ports=_fixture_ports(peer),
        )
        self.assertEqual(summary["accepted"], 0)
        self.assertEqual(self.b.forum.count_posts("eng-1"), 0)

    def test_an_explicit_author_list_accepts_only_those_authors(self) -> None:
        stranger, _secret = generate_identity()
        self.a.forum.add_identity(stranger, "rogue", _secret)
        self.post("the legitimate finding")
        self.a.forum.author_post(
            "bogus", stranger, board="eng-1", difficulty=DIFFICULTY
        )
        summary = self.sync(boards="eng-1", auto_sync=True, accepted_authors=stranger)
        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(summary["refused"], 1)
        self.assertEqual(self.b.forum.board_posts("eng-1")[0]["author"], stranger)

    def test_a_board_the_peer_was_not_added_for_is_refused(self) -> None:
        self.post("finding", board="eng-2")
        self.b.forum.add_follow(self.address)
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 0)
        self.assertEqual(self.b.forum.count_posts("eng-2"), 0)


class PeerEndpointTests(FederationFixture):
    """What the peer exposes, and who may ask."""

    def boards_url(self) -> str:
        return f"http://{self.a_addr}/forum/boards"

    def test_boards_are_served(self) -> None:
        import requests

        self.post("a finding")
        response = requests.get(
            self.boards_url(),
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=10,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["boards"], ["eng-1"])

    def test_posts_are_served_with_a_continuation(self) -> None:
        import requests

        first = self.post("one")
        self.post("two")
        full = requests.get(
            f"http://{self.a_addr}/forum/boards/eng-1",
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=10,
        ).json()
        self.assertEqual(len(full["posts"]), 2)
        since = requests.get(
            f"http://{self.a_addr}/forum/boards/eng-1?since={first.hash}",
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=10,
        ).json()
        self.assertEqual([p["body"] for p in since["posts"]], ["two"])

    def test_an_unauthenticated_peer_is_refused(self) -> None:
        import requests

        self.assertEqual(requests.get(self.boards_url(), timeout=10).status_code, 401)

    def test_an_unreachable_peer_reports_itself_clearly(self) -> None:
        self.b.forum.add_peer("127.0.0.1:1", boards="eng-1", auto_sync=True)
        with self.assertRaises(FederationError):
            sync_peer(
                self.b.forum,
                self.b.forum.get_peer("127.0.0.1:1"),
                difficulty=DIFFICULTY,
                i2p_proxy="http://127.0.0.1:4444",
                token=TOKEN,
                allow_private=True,
                allowed_ports=frozenset({80, 8080, 1}),
            )

    def test_a_wrong_token_is_refused(self) -> None:
        self.post("a finding")
        self.b.forum.add_follow(self.address)
        self.b.forum.add_peer(self.a_addr, boards="eng-1", auto_sync=True)
        with self.assertRaises(FederationError):
            peer = self.b.forum.get_peer(self.a_addr)
            sync_peer(
                self.b.forum,
                peer,
                difficulty=DIFFICULTY,
                i2p_proxy="http://127.0.0.1:4444",
                token="not-the-token",
                allow_private=True,
                allowed_ports=_fixture_ports(peer),
            )


class ForumPostApiTests(FederationFixture):
    """The dashboard and CLI author through this endpoint."""

    def setUp(self) -> None:
        super().setUp()
        # setUp already installed the identity this fixture posts as, so the
        # client is the one the fixture owns.
        self.ident = {"address": self.address}
        self.client = self.app_a.test_client()
        self.headers = {"Authorization": f"Bearer {TOKEN}"}

    def test_a_post_is_authorised_and_stored(self) -> None:
        response = self.client.post(
            "/forum/posts",
            json={"board": "eng-1", "body": "finding: exposed admin panel"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 200)
        stored = self.client.get(
            "/forum/boards/eng-1", headers=self.headers
        ).get_json()["posts"]
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["body"], "finding: exposed admin panel")
        self.assertEqual(stored[0]["author"], self.ident["address"])

    def test_an_empty_body_is_refused(self) -> None:
        response = self.client.post(
            "/forum/posts",
            json={"board": "eng-1", "body": "   "},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_a_foreign_identity_is_refused(self) -> None:
        # The endpoint must never post as an identity it does not hold.
        stranger, _secret = generate_identity()
        response = self.client.post(
            "/forum/posts",
            json={"board": "eng-1", "body": "x", "author": stranger},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_an_oversized_body_is_refused(self) -> None:
        response = self.client.post(
            "/forum/posts",
            json={"board": "eng-1", "body": "x" * 20000},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_a_bad_board_name_is_refused(self) -> None:
        response = self.client.post(
            "/forum/posts",
            json={"board": "../etc", "body": "x"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_posting_without_an_identity_is_refused(self) -> None:
        response = self.app_b.test_client().post(
            "/forum/posts",
            json={"board": "eng-1", "body": "x"},
            headers=self.headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_the_endpoint_requires_a_token(self) -> None:
        response = self.app_a.test_client().post(
            "/forum/posts", json={"board": "eng-1", "body": "x"}
        )
        self.assertEqual(response.status_code, 401)

    def test_a_post_made_here_replicates_to_another_node(self) -> None:
        self.client.post(
            "/forum/posts",
            json={"board": "eng-1", "body": "posted over HTTP"},
            headers=self.headers,
        )
        self.b.forum.add_follow(self.ident["address"])
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(
            self.b.forum.board_posts("eng-1")[0]["body"], "posted over HTTP"
        )


if __name__ == "__main__":
    unittest.main()
