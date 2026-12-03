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
from urllib.parse import quote

import requests

from .errors import I2cncitError
from .validation import host_is_dialable, split_host_port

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


def fetch_boards(
    peer: dict,
    i2p_proxy: str,
    token: str,
    *,
    allow_private: bool = False,
    allowed_ports: frozenset[int] | None = None,
) -> list[str]:
    response = _get(
        peer,
        i2p_proxy,
        token,
        "/forum/boards",
        allow_private=allow_private,
        allowed_ports=allowed_ports,
    )
    data = response.json()
    boards = data.get("boards") if isinstance(data, dict) else None
    if not isinstance(boards, list):
        raise FederationError("peer did not return a board list")
    return [str(b) for b in boards if isinstance(b, str)]


def fetch_posts(
    peer: dict,
    board: str,
    since_hash: str,
    i2p_proxy: str,
    token: str,
    *,
    allow_private: bool = False,
    allowed_ports: frozenset[int] | None = None,
) -> list[dict]:
    # Board names and the since cursor both come off the wire (the board list is
    # the peer's own answer), so they are percent-encoded: an unencoded board
    # name of "../../foo" would otherwise rewrite the path on the peer origin.
    path = "/forum/boards/%s?limit=500" % quote(board, safe="")
    if since_hash:
        path += "&since=%s" % quote(since_hash, safe="")
    response = _get(
        peer,
        i2p_proxy,
        token,
        path,
        allow_private=allow_private,
        allowed_ports=allowed_ports,
    )
    data = response.json()
    posts = data.get("posts") if isinstance(data, dict) else None
    if not isinstance(posts, list):
        raise FederationError("peer did not return a post list")
    return [p for p in posts if isinstance(p, dict)]


def _get(
    peer: dict,
    i2p_proxy: str,
    token: str,
    path: str,
    *,
    allow_private: bool = False,
    allowed_ports: frozenset[int] | None = None,
) -> requests.Response:
    """Fetch one peer resource, refusing oversized answers.

    The body is streamed and read in chunks up to a hard cap, and the read is
    abandoned as soon as the cap is exceeded. Without the stream a peer that
    claims a huge body decides how much memory and bandwidth this node spends.

    The address is checked first: a clearnet peer goes through the same
    outbound-URL policy as a bot call, so a peer entry (or anything that can
    write one) cannot turn this node into a prober of the local network. Only
    ``allow_private`` unlocks private/loopback, exactly as for bots.
    """
    url = peer_url(
        peer, path, allow_private=allow_private, allowed_ports=allowed_ports
    )
    proxies = _proxies(peer, i2p_proxy)
    try:
        response = requests.get(
            url,
            timeout=SYNC_TIMEOUT,
            headers=headers(token),
            proxies=proxies,
            stream=True,
        )
    except requests.RequestException as exc:
        raise FederationError(
            f"could not reach {peer['address']}: {type(exc).__name__}"
        ) from exc
    if response.status_code != 200:
        response.close()
        raise FederationError(
            f"{peer['address']} answered HTTP {response.status_code} for {path}"
        )

    declared = response.headers.get("Content-Length")
    if declared and declared.isdigit() and int(declared) > MAX_PULL_BYTES:
        response.close()
        raise FederationError(
            f"{peer['address']} claims {declared} bytes, over the "
            f"{MAX_PULL_BYTES} limit"
        )

    body = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            body += chunk
            if len(body) > MAX_PULL_BYTES:
                response.close()
                raise FederationError(
                    f"{peer['address']} returned more than {MAX_PULL_BYTES} bytes"
                )
    except requests.RequestException as exc:
        raise FederationError(f"{peer['address']} failed mid-download") from exc
    finally:
        response.close()

    # A normal Response shaped from the bytes already read, so the callers keep
    # their .json() and .text interface.
    return _bounded_response(response, bytes(body))


def peer_url(
    peer: dict,
    path: str,
    *,
    allow_private: bool = False,
    allowed_ports: frozenset[int] | None = None,
) -> str:
    """Build a peer URL. I2P destinations carry no port; clearnet ones may.

    A clearnet peer host must pass the dialable policy, and its port must be one
    the operator allowed — the same two gates ``botcomms`` applies before it
    dials a bot. Without them a peer entry is an outbound-request primitive for
    whatever the container or host can reach.
    """
    address = peer["address"]
    if address.lower().endswith((".i2p", ".b32")):
        return f"http://{address}{path}"
    host, port = split_host_port(address)
    if not host:
        raise FederationError(f"peer address {address!r} has no host")
    if not host_is_dialable(host, allow_private=allow_private):
        raise FederationError(
            f"peer address {host} is not dialable (private/loopback targets "
            "need C2_ALLOW_PRIVATE_TARGETS=1)"
        )
    if allowed_ports is not None and (port or 8080) not in allowed_ports:
        raise FederationError(
            f"peer port {port or 8080} is not in C2_ALLOWED_PORTS"
        )
    return f"http://{host}:{port or 8080}{path}"


def sync_peer(
    store,
    peer: dict,
    *,
    difficulty: int,
    i2p_proxy: str,
    token: str,
    allow_private: bool = False,
    allowed_ports: frozenset[int] | None = None,
) -> dict[str, Any]:
    """Pull every board this peer serves, and ingest what it returns."""
    boards = fetch_boards(
        peer,
        i2p_proxy,
        token,
        allow_private=allow_private,
        allowed_ports=allowed_ports,
    )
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
            incoming = fetch_posts(
                peer,
                board,
                since,
                i2p_proxy,
                token,
                allow_private=allow_private,
                allowed_ports=allowed_ports,
            )
        except FederationError as exc:
            summary["errors"].append(f"{board}: {exc}")
            continue
        result = store.ingest(incoming, peer=peer, difficulty=difficulty)
        summary["accepted"] += len(result["accepted"])
        summary["refused"] += len(result["refused"])
    return summary


def _bounded_response(original: requests.Response, body: bytes) -> requests.Response:
    """A fresh Response carrying the capped body and the original status."""
    rebuilt = requests.Response()
    rebuilt.status_code = original.status_code
    rebuilt.headers.update(
        {k: v for k, v in original.headers.items() if k.lower() != "content-length"}
    )
    rebuilt.headers["Content-Length"] = str(len(body))
    rebuilt._content = body
    return rebuilt


__all__ = [
    "FederationError",
    "fetch_boards",
    "fetch_posts",
    "headers",
    "peer_url",
    "sync_peer",
]
