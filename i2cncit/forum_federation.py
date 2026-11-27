"""Federation: pulling posts from peers you have explicitly added.

The transport is plain HTTP over I2P — the same pattern the bot client uses for
`.i2p` destinations. Being an I2P address, a peer is not discoverable, which is
part of the point: you add it by hand, and only nodes you named can ever be
contacted.

Sync is pull-only. A node asks a peer for the posts it does not have and merges
them locally; no peer ever writes into this store except by being followed by
you and passing every signature and proof-of-work check on the way in.
"""

from __future__ import annotations

import logging
from typing import Any

import requests

from .errors import I2cncitError
from .validation import split_host_port

LOG = logging.getLogger("i2cncit.federation")

SYNC_TIMEOUT = 30
MAX_PULL_BYTES = 4 * 1024 * 1024


class FederationError(I2cncitError):
    """A peer could not be reached, or answered unusably."""


def _proxies(peer: dict, i2p_proxy: str) -> dict[str, str] | None:
    address = peer["address"].lower()
    if address.endswith((".i2p", ".b32")):
        return {"http": i2p_proxy, "https": i2p_proxy}
    return None


def headers(token: str) -> dict[str, str]:
    """Bearer header when the server needs one to serve its own board.

    A peer that requires a token is one you share the secret with; that is the
    normal case when both ends are your own C2 instances.
    """
    return {"Authorization": f"Bearer {token}"} if token else {}


def fetch_boards(peer: dict, i2p_proxy: str, token: str) -> list[str]:
    response = _get(peer, i2p_proxy, token, "/forum/boards")
    data = response.json()
    boards = data.get("boards") if isinstance(data, dict) else None
    if not isinstance(boards, list):
        raise FederationError("peer did not return a board list")
    return [str(b) for b in boards if isinstance(b, str)]


def fetch_posts(
    peer: dict, board: str, since_hash: str, i2p_proxy: str, token: str
) -> list[dict]:
    path = f"/forum/boards/{board}?limit=500"
    if since_hash:
        path += f"&since={since_hash}"
    response = _get(peer, i2p_proxy, token, path)
    data = response.json()
    posts = data.get("posts") if isinstance(data, dict) else None
    if not isinstance(posts, list):
        raise FederationError("peer did not return a post list")
    return [p for p in posts if isinstance(p, dict)]


def _get(peer: dict, i2p_proxy: str, token: str, path: str) -> requests.Response:
    url = peer_url(peer, path)
    proxies = _proxies(peer, i2p_proxy)
    try:
        response = requests.get(
            url,
            timeout=SYNC_TIMEOUT,
            headers=headers(token),
            proxies=proxies,
            stream=False,
        )
    except requests.RequestException as exc:
        raise FederationError(
            f"could not reach {peer['address']}: {type(exc).__name__}"
        ) from exc
    if response.status_code != 200:
        raise FederationError(
            f"{peer['address']} answered HTTP {response.status_code} for {path}"
        )
    if len(response.content) > MAX_PULL_BYTES:
        raise FederationError(
            f"{peer['address']} returned more than {MAX_PULL_BYTES} bytes"
        )
    return response


def peer_url(peer: dict, path: str) -> str:
    """Build a peer URL. I2P destinations carry no port; clearnet ones may."""
    address = peer["address"]
    if address.lower().endswith((".i2p", ".b32")):
        return f"http://{address}{path}"
    host, port = split_host_port(address)
    if not host:
        raise FederationError(f"peer address {address!r} has no host")
    return f"http://{host}:{port or 8080}{path}"


def sync_peer(
    store, peer: dict, *, difficulty: int, i2p_proxy: str, token: str
) -> dict[str, Any]:
    """Pull every board this peer serves, and ingest what it returns."""
    boards = fetch_boards(peer, i2p_proxy, token)
    # A peer is only trusted for the boards it was added for.
    allowed = {b.strip() for b in (peer.get("boards") or "").split(",") if b.strip()}
    summary = {
        "peer": peer["address"],
        "boards": boards,
        "accepted": 0,
        "refused": 0,
        "errors": [],
    }
    for board in boards:
        if allowed and board not in allowed:
            summary["errors"].append(f"board {board} not in scope for this peer")
            continue
        since = ""
        existing = store.board_posts(board, limit=1000)
        if existing:
            since = existing[-1]["hash"]
        try:
            incoming = fetch_posts(peer, board, since, i2p_proxy, token)
        except FederationError as exc:
            summary["errors"].append(f"{board}: {exc}")
            continue
        result = store.ingest(incoming, peer=peer, difficulty=difficulty)
        summary["accepted"] += len(result["accepted"])
        summary["refused"] += len(result["refused"])
    return summary


__all__ = [
    "FederationError",
    "fetch_boards",
    "fetch_posts",
    "headers",
    "peer_url",
    "sync_peer",
]
