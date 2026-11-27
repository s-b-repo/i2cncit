"""Federated findings board: identities, signed posts and proof of work.

The model is a federated message log, and the design decisions are driven by
one constraint: **you only sync with peers you explicitly add.** Nothing here
grants trust to an unknown instance, because there is no open federation.

* **Identity** is an ed25519 keypair. The public key *is* the address; there is
  no registration and no directory. Identity secrets are stored sealed under
  the data-encryption key, like the 2FA secrets.
* **Posts are immutable and signed.** A post cannot be edited or deleted, only
  contradicted by a later post. A receiver never has to trust a peer to be
  honest, because a forged signature is rejected locally.
* **Proof of work** is Hashcash — a partial SHA-256 collision on the canonical
  post, with a difficulty measured in leading zero bits. It is deliberately
  boring: the goal is a flooding cost, not a consensus mechanism. Verify costs
  one hash; forge costs 2^bits.
* **Replication is pull-based.** A peer serves its posts; you pull the ones you
  do not have. There is no push channel to open, and no peer can write into your
  store except by being followed by you and passing every signature check.

Because the transport is plain HTTP over I2P, a peer address is a `.i2p`
destination you added by hand — which is the same authorisation rule as the
roster.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

LOG = logging.getLogger("i2cncit.forum")

# Default work factor: leading zero bits of the post hash. 20 bits is roughly a
# tenth of a second of desktop CPU per post, and a flood of them is visible.
DEFAULT_DIFFICULTY = 20
MAX_DIFFICULTY = 40
# Posts longer than this are refused before any hashing happens.
MAX_POST_BYTES = 8192
MAX_THREAD_ID = 64


class ForumError(Exception):
    """A post, identity or peer failed validation."""


# --------------------------------------------------------------------------
# encoding helpers
# --------------------------------------------------------------------------


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.strip().encode("ascii"), validate=True)


def canonical(post: dict[str, Any]) -> bytes:
    """The exact bytes that are signed and hashed.

    Everything a receiver must be able to recompute goes in here, in a fixed
    key order, with separators that cannot appear inside a base64 field. If two
    implementations disagree about these bytes the signatures diverge, so this
    function is the specification.
    """
    fields = (
        str(post["author"]),
        str(post["board"]),
        str(post["kind"]),
        str(post["parent"]),
        str(post["body"]),
        str(post["created_at"]),
        str(post["pow_nonce"]),
    )
    return "\n".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")


def post_digest(post: dict[str, Any]) -> bytes:
    return hashlib.sha256(canonical(post)).digest()


def post_hash(post: dict[str, Any]) -> str:
    """Hex digest of the canonical post — what is stored and compared."""
    return post_digest(post).hex()


def _leading_zero_bits(digest: bytes) -> int:
    value = int.from_bytes(digest, "big")
    if value == 0:
        return 256
    return (len(digest) * 8) - value.bit_length()


def difficulty_of(post: dict[str, Any]) -> int:
    return _leading_zero_bits(post_digest(post))


# --------------------------------------------------------------------------
# identities
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Identity:
    """A public identity. The address is the base64 public key."""

    address: str
    label: str = ""

    @property
    def short(self) -> str:
        return self.address[:12] + "…" if len(self.address) > 12 else self.address


def generate_identity() -> tuple[str, str]:
    """Return ``(address, secret_key_b64)``. The secret is shown once."""
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return _public_address(key), _b64(raw)


def _public_address(key: Ed25519PrivateKey | Ed25519PublicKey) -> str:
    """The base64 public key for either a private or a public key object."""
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    raw = public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return _b64(raw)


def load_private_key(secret_b64: str) -> Ed25519PrivateKey:
    try:
        raw = _unb64(secret_b64)
    except Exception as exc:
        raise ForumError("identity secret is not valid base64") from exc
    if len(raw) != 32:
        raise ForumError("identity secret must decode to 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_for(address: str) -> Ed25519PublicKey | None:
    try:
        return Ed25519PublicKey.from_public_bytes(_unb64(address))
    except Exception:
        return None


def validate_address(address: str) -> bool:
    return public_key_for(address) is not None


def sign_post(secret_b64: str, post: dict[str, Any]) -> str:
    key = load_private_key(secret_b64)
    return _b64(key.sign(canonical(post)))


def verify_post(post: dict[str, Any]) -> bool:
    """Recompute the signature over the canonical post."""
    signature = post.get("signature", "")
    address = post.get("author", "")
    key = public_key_for(address)
    if key is None or not signature:
        return False
    try:
        key.verify(_unb64(signature), canonical(post))
    except Exception:  # InvalidSignature, and any decode failure
        return False
    return True


# --------------------------------------------------------------------------
# proof of work
# --------------------------------------------------------------------------


def find_nonce(
    post: dict[str, Any], difficulty: int, *, max_tries: int = 4_000_000
) -> int:
    """Search for a nonce that meets ``difficulty``.

    ``max_tries`` bounds the work so a misconfigured difficulty cannot hang an
    operator's terminal forever; it fails loudly instead.
    """
    if not 0 <= difficulty <= MAX_DIFFICULTY:
        raise ForumError(f"difficulty must be 0..{MAX_DIFFICULTY}, got {difficulty}")
    candidate = dict(post, pow_nonce="0")
    for nonce in range(max_tries):
        candidate["pow_nonce"] = str(nonce)
        if _leading_zero_bits(post_digest(candidate)) >= difficulty:
            return nonce
    raise ForumError(
        f"could not find a nonce at difficulty {difficulty} within "
        f"{max_tries} attempts; lower the board difficulty"
    )


def meets_difficulty(post: dict[str, Any], difficulty: int) -> bool:
    return difficulty_of(post) >= difficulty


# --------------------------------------------------------------------------
# posts
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Post:
    hash: str
    author: str
    board: str
    kind: str
    parent: str
    body: str
    created_at: str
    pow_nonce: str
    signature: str

    @property
    def as_dict(self) -> dict[str, Any]:
        return {
            "hash": self.hash,
            "author": self.author,
            "board": self.board,
            "kind": self.kind,
            "parent": self.parent,
            "body": self.body,
            "created_at": self.created_at,
            "pow_nonce": self.pow_nonce,
            "signature": self.signature,
        }


def _clean_field(value: Any, what: str, *, allow_empty: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ForumError(f"{what} must be a string")
    text = value.strip()
    if not allow_empty and not text:
        raise ForumError(f"{what} must not be empty")
    if any(ch in text for ch in "\x00\r\n") or len(text) > 512:
        raise ForumError(f"{what} is invalid or too long")
    return text


def build_post(
    body: str,
    secret_b64: str,
    *,
    board: str,
    kind: str = "note",
    parent: str = "",
    difficulty: int = DEFAULT_DIFFICULTY,
    created_at: str | None = None,
) -> Post:
    """Compose, sign and solve a post. The signature covers everything."""
    body_text = body if isinstance(body, str) else ""
    if not body_text.strip():
        raise ForumError("a post body is required")
    if len(body_text.encode("utf-8")) > MAX_POST_BYTES:
        raise ForumError(f"post body exceeds {MAX_POST_BYTES} bytes")

    key = load_private_key(secret_b64)
    post: dict[str, Any] = {
        "author": _public_address(key),
        "board": _clean_field(board, "board"),
        "kind": _clean_field(kind, "kind"),
        "parent": _clean_field(parent, "parent", allow_empty=True),
        "body": body_text,
        "created_at": (
            created_at or datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        ),
        "pow_nonce": "0",
    }
    nonce = find_nonce(post, difficulty)
    post["pow_nonce"] = str(nonce)
    post["signature"] = sign_post(secret_b64, post)
    return Post(
        hash=post_hash(post),
        author=post["author"],
        board=post["board"],
        kind=post["kind"],
        parent=post["parent"],
        body=post["body"],
        created_at=post["created_at"],
        pow_nonce=post["pow_nonce"],
        signature=post["signature"],
    )


def accept_post(data: Any, difficulty: int) -> tuple[bool, str, Post | None]:
    """Validate an incoming post against every rule a receiver enforces.

    Order matters: the cheapest checks run first, so a flood of junk is rejected
    before anything is hashed or stored. ``(ok, reason, post)``.
    """
    if not isinstance(data, dict):
        return False, "post must be an object", None
    try:
        author = _clean_field(data.get("author"), "author")
        board = _clean_field(data.get("board"), "board")
        kind = _clean_field(data.get("kind"), "kind")
        parent = _clean_field(data.get("parent"), "parent", allow_empty=True)
        body = data.get("body", "")
        created_at = _clean_field(data.get("created_at"), "created_at")
        pow_nonce = _clean_field(data.get("pow_nonce"), "pow_nonce")
        signature = _clean_field(data.get("signature"), "signature")
    except ForumError as exc:
        return False, str(exc), None

    if not isinstance(body, str) or not body.strip():
        return False, "a post body is required", None
    if len(body.encode("utf-8")) > MAX_POST_BYTES:
        return False, "post body too large", None
    if len(parent) > MAX_THREAD_ID:
        return False, "parent id too long", None
    if len(pow_nonce) > 32 or (pow_nonce and not pow_nonce.isdigit()):
        return False, "pow_nonce must be digits", None

    post = {
        "author": author,
        "board": board,
        "kind": kind,
        "parent": parent,
        "body": body,
        "created_at": created_at,
        "pow_nonce": pow_nonce,
    }
    post["signature"] = signature

    if not verify_post(post):
        return False, "signature did not verify", None
    if not meets_difficulty(post, difficulty):
        return False, f"proof of work below difficulty {difficulty}", None

    return (
        True,
        "",
        Post(
            hash=post_hash(post),
            author=author,
            board=board,
            kind=kind,
            parent=parent,
            body=body,
            created_at=created_at,
            pow_nonce=pow_nonce,
            signature=signature,
        ),
    )


# --------------------------------------------------------------------------
# boards and peers
# --------------------------------------------------------------------------


def validate_board(name: str) -> str:
    """Board names are URL-safe and short, because they appear in routes."""
    cleaned = _clean_field(name, "board").lower()
    if not all(ch.isalnum() or ch in "-_." for ch in cleaned):
        raise ForumError("board name may only contain letters, digits, - _ .")
    if cleaned.startswith(".") or ".." in cleaned:
        raise ForumError("board name must not be a path")
    return cleaned


__all__ = [
    "DEFAULT_DIFFICULTY",
    "MAX_DIFFICULTY",
    "ForumError",
    "Identity",
    "Post",
    "accept_post",
    "build_post",
    "canonical",
    "difficulty_of",
    "find_nonce",
    "generate_identity",
    "load_private_key",
    "meets_difficulty",
    "post_hash",
    "public_key_for",
    "sign_post",
    "validate_address",
    "validate_board",
    "verify_post",
]
