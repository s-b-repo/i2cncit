"""Tests for the I2P router console client.

No router is involved: the session is a stub that records requests and returns
canned console pages, so what is under test is the client's *contract* with the
router -- CSRF nonce handling, refusal to believe a bare 200, the bounded page
read, and the failure backoff.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import requests

from i2cncit.i2p import (
    BACKOFF_MAX,
    BACKOFF_START,
    I2PRouter,
    MagnetResult,
)

_ROOT_TMP = tempfile.TemporaryDirectory(prefix="i2p-")
ROOT = Path(_ROOT_TMP.name)


def tearDownModule():
    _ROOT_TMP.cleanup()


CONSOLE_PAGE = "<html><title>I2P Router Console</title></html>"
SNARK_FORM = (
    "<html><form action='/i2psnark/' method='POST'>"
    "<input type='hidden' name='nonce' value='NONCE123'>"
    "<input name='magnet'></form></html>"
)
MAGNET = "magnet:?xt=urn:btih:" + "a" * 40 + "&dn=test"


class StubResponse:
    def __init__(self, status_code: int = 200, text: str = "", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.closed = False

    def iter_content(self, chunk_size=8192):
        yield self.text.encode("utf-8")

    def close(self):
        self.closed = True


class StubSession:
    """Records what the client asked for; answers from a scripted table."""

    def __init__(self, pages=None, posts=None):
        self.pages = pages or {}
        self.posts = posts or {}
        self.gets: list[str] = []
        self.sent: list[dict] = []

    def get(self, url, **kwargs):
        self.gets.append(url)
        return self.pages.get(url, StubResponse(200, CONSOLE_PAGE))

    def post(self, url, **kwargs):
        self.sent.append({"url": url, "data": kwargs.get("data")})
        key = (url, kwargs.get("data", {}).get("nonce"))
        if key in self.posts:
            return self.posts[key]
        return StubResponse(302, "")


def build(**kwargs):
    router = I2PRouter(
        "http://127.0.0.1:7657/",
        session=kwargs.pop("session", None) or StubSession(),
        **kwargs,
    )
    return router


class MagnetTests(unittest.TestCase):
    def test_a_magnet_without_xt_is_rejected(self) -> None:
        # Without an xt=urn:btih: there is nothing to find in the torrent
        # list, so the add could never be verified.
        result = build().add_magnet("magnet:?dn=no-hash")
        self.assertFalse(result.ok)
        self.assertIn("btih", result.detail)

    def test_a_non_magnet_is_rejected(self) -> None:
        result = build().add_magnet("http://example.com/x.torrent")
        self.assertFalse(result.ok)

    def test_nonce_is_scraped_and_sent(self) -> None:
        session = StubSession(pages={"http://127.0.0.1:7657/i2psnark/": StubResponse(200, SNARK_FORM)})
        build(session=session).add_magnet(MAGNET)
        self.assertEqual(session.sent[0]["data"]["nonce"], "NONCE123")

    def test_a_302_alone_does_not_count_as_added(self) -> None:
        # The bug this module exists for: the console answers 302 and the
        # torrent list never changes. The infohash check must catch it.
        router = build()
        result = router.add_magnet(MAGNET)
        self.assertFalse(result.ok)
        self.assertIn("not listed", result.detail)
        self.assertEqual(router.added(), set())

    def test_listed_infohash_confirms_the_add(self) -> None:
        listed = CONSOLE_PAGE + f"<a href='magnet:?xt=urn:btih:{'a' * 40}'>test</a>"
        session = StubSession(
            pages={
                "http://127.0.0.1:7657/i2psnark/": StubResponse(200, listed),
            }
        )
        router = build(session=session)
        result = router.add_magnet(MAGNET)
        self.assertIsInstance(result, MagnetResult)
        self.assertTrue(result.ok, result.detail)
        self.assertIn(MAGNET, router.added())

    def test_403_retries_once_with_a_fresh_nonce(self) -> None:
        session = StubSession(
            posts={
                ("http://127.0.0.1:7657/i2psnark/", "NONCE123"): StubResponse(403, ""),
            }
        )
        result = build(session=session).add_magnet(MAGNET)
        # second attempt (empty nonce) also fails to list -> honest failure
        self.assertFalse(result.ok)
        self.assertEqual(len(session.sent), 2)


class ReadBoundTests(unittest.TestCase):
    def test_an_oversized_console_page_is_refused(self) -> None:
        huge = "x" * (3 * 1024 * 1024)
        session = StubSession(
            pages={"http://127.0.0.1:7657/i2psnark/": StubResponse(200, huge)}
        )
        self.assertIsNone(build(session=session).nonce())


class BackoffTests(unittest.TestCase):
    def test_failures_open_a_hold_that_clears_on_success(self) -> None:
        router = build(session=StubSession(posts={}))  # every add fails the list check
        router._note_result(False)
        self.assertTrue(router.cooling_down())
        hold = router._hold_until
        router._note_result(False)
        self.assertGreater(router._hold_until, hold)
        router._note_result(True)
        self.assertFalse(router.cooling_down())

    def test_the_hold_is_capped(self) -> None:
        router = build()
        for _ in range(20):
            router._note_result(False)
        remaining = router._hold_until - __import__("time").monotonic()
        self.assertLessEqual(remaining, BACKOFF_MAX + 0.001)
        self.assertGreaterEqual(remaining, BACKOFF_START - 0.001)

    def test_wait_ready_checks_once_even_with_zero_timeout(self) -> None:
        router = build()
        self.assertTrue(router.wait_ready(0))


if __name__ == "__main__":
    unittest.main()