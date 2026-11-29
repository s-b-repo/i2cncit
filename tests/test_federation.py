"""Federation over real HTTP: two nodes, real sockets.

The unit tests around the board check signatures, proof of work and the peer
gate in isolation. This exercises the path that actually runs in a deployment:
one node serves its boards over HTTP and another pulls from it. Both sides run
as real servers on loopback, so the transport, the `since=` continuation and the
per-peer author restriction are all covered rather than mocked.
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

from i2cncit.app import create_app
from i2cncit.config import Settings
from i2cncit.crypto import generate_master_key
from i2cncit.forum import generate_identity
from i2cncit.forum_federation import FederationError, sync_peer
from i2cncit.validation import split_host_port

_TMP = tempfile.TemporaryDirectory(prefix="i2cncit-fed-")
BASE = Path(_TMP.name)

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


def tearDownModule() -> None:
    _TMP.cleanup()


def node(name: str, case: unittest.TestCase | None = None):
    """A real server, plus the services behind it, on an ephemeral port.

    The directory is unique per test: sharing it means the second test to run
    sees the first test's posts, peers and follows already in the database.
    """
    suffix = f"-{re.sub(r'[^A-Za-z0-9]+', '-', case.id())}" if case else ""
    base = BASE / f"{name}{suffix}"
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
    def setUp(self) -> None:
        os.environ["C2_MASTER_KEY"] = MASTER
        self._app_a, self.a, self._server_a, self.a_addr = node("a", self)
        self._app_b, self.b, self._server_b, self.b_addr = node("b", self)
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


class TwoNodeSyncTests(FederationFixture):
    def test_a_post_replicates_to_a_following_node(self) -> None:
        post = self.post("finding: exposed admin panel")
        self.b.forum.add_follow(self.address)

        summary = self.sync(boards="eng-1", auto_sync=True)

        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(summary["refused"], 0)
        stored = self.b.forum.board_posts("eng-1")
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["hash"], post.hash)
        self.assertEqual(stored[0]["body"], "finding: exposed admin panel")
        self.assertEqual(stored[0]["author"], self.address)

    def test_a_second_sync_transfers_only_the_new_post(self) -> None:
        self.post("first")
        self.b.forum.add_follow(self.address)
        self.assertEqual(self.sync(boards="eng-1", auto_sync=True)["accepted"], 1)
        self.post("second")

        # Only the new post is transferred, and it is not refused.
        summary = self.sync(boards="eng-1", auto_sync=True)

        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(summary["refused"], 0)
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
        # Nothing new is even fetched, because the continuation skips it.
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 0)
        self.assertEqual(len(self.b.forum.board_posts("eng-1")), 1)

    def test_a_node_without_the_follow_refuses_the_post(self) -> None:
        self.post("an unsolicited finding")
        self.b.forum.add_peer(self.a_addr, boards="eng-1", auto_sync=True)
        # No follow and no explicit author list: nothing is accepted.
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
        stranger, stranger_secret = generate_identity()
        self.a.forum.add_identity(stranger, "rogue", stranger_secret)
        self.post("the legitimate finding")
        self.a.forum.author_post(
            "bogus", stranger, board="eng-1", difficulty=DIFFICULTY
        )

        # Only the rogue is listed, so the followed identity's post is refused.
        summary = self.sync(boards="eng-1", auto_sync=True, accepted_authors=stranger)

        self.assertEqual(summary["accepted"], 1)
        self.assertEqual(summary["refused"], 1)
        stored = self.b.forum.board_posts("eng-1")
        self.assertEqual(stored[0]["author"], stranger)

    def test_a_board_the_peer_was_not_added_for_is_refused(self) -> None:
        self.post("finding", board="eng-2")
        self.b.forum.add_follow(self.address)
        summary = self.sync(boards="eng-1", auto_sync=True)
        self.assertEqual(summary["accepted"], 0)
        self.assertEqual(self.b.forum.count_posts("eng-2"), 0)


from i2cncit import forum_federation
from i2cncit.forum_federation import FederationError, fetch_posts, peer_url


class PeerUrlPolicyTests(unittest.TestCase):
    """A clearnet peer goes through the same outbound-URL policy as a bot."""

    def test_a_private_peer_address_is_refused_unless_allowed(self) -> None:
        with self.assertRaises(FederationError):
            peer_url({"address": "10.1.2.3"}, "/forum/boards")
        with self.assertRaises(FederationError):
            peer_url({"address": "169.254.169.254"}, "/forum/boards")
        with self.assertRaises(FederationError):
            peer_url({"address": "localhost"}, "/forum/boards")
        # A lab deployment opts in, the same way bots do.
        url = peer_url(
            {"address": "127.0.0.1:9999"},
            "/forum/boards",
            allow_private=True,
            allowed_ports=frozenset({9999}),
        )
        self.assertEqual(url, "http://127.0.0.1:9999/forum/boards")

    def test_a_port_outside_the_allowed_set_is_refused(self) -> None:
        with self.assertRaises(FederationError):
            peer_url(
                {"address": "203.0.113.9:9999"},
                "/forum/boards",
                allowed_ports=frozenset({80, 8080}),
            )

    def test_an_i2p_peer_keeps_its_destination_form(self) -> None:
        url = peer_url({"address": "peer.b32.i2p"}, "/forum/boards")
        self.assertEqual(url, "http://peer.b32.i2p/forum/boards")

    def test_a_hostname_with_no_host_is_refused(self) -> None:
        with self.assertRaises(FederationError):
            peer_url({"address": ":8080"}, "/forum/boards")

    def test_a_board_name_cannot_rewrite_the_path(self) -> None:
        # The board list is the peer's own answer, so a name of "../../admin"
        # must not become a path traversal on the peer origin.
        seen: list[str] = []

        class _Capture:
            status_code = 200
            headers = {"Content-Type": "application/json"}

            def iter_content(self, chunk_size=8192):
                yield b'{"posts": []}'

            def close(self):
                pass

        def fake_get(url, **kwargs):
            seen.append(url)
            return _Capture()

        original = forum_federation.requests.get
        forum_federation.requests.get = fake_get
        try:
            fetch_posts(
                {"address": "peer.b32.i2p"},
                "../../admin",
                "",
                "http://127.0.0.1:4444",
                "",
            )
        finally:
            forum_federation.requests.get = original
        self.assertEqual(len(seen), 1)
        url = seen[0]
        self.assertIn("/forum/boards/", url)
        self.assertNotIn("../../", url.split("?", 1)[0])
        self.assertIn("%2F", url)  # the slashes arrived percent-encoded


class PeerEndpointTests(FederationFixture):
    """What the peer exposes, and who may ask."""

    def test_boards_are_served(self) -> None:
        self.post("a finding")
        self.b.forum.add_follow(self.address)
        import requests

        response = requests.get(
            f"http://{self.a_addr}/forum/boards",
            headers={"Authorization": f"Bearer {TOKEN}"},
            timeout=10,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["boards"], ["eng-1"])

    def test_posts_are_served_with_a_continuation(self) -> None:
        first = self.post("one")
        self.post("two")
        import requests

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
        self.assertEqual(len(since["posts"]), 1)
        self.assertEqual(since["posts"][0]["body"], "two")

    def test_an_unauthenticated_peer_is_refused(self) -> None:
        import requests

        response = requests.get(f"http://{self.a_addr}/forum/boards", timeout=10)
        self.assertEqual(response.status_code, 401)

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


if __name__ == "__main__":
    unittest.main()
