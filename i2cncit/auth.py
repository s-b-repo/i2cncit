"""Bearer-token authentication.

``require_auth`` guards every control endpoint. There is deliberately no
"local requests are trusted" bypass: with a token configured, the loopback
client must present it too, otherwise a local exploit of any other service on
the box becomes full C2 access.

The comparison is constant-time over SHA-256 digests, so a token cannot be
recovered one character at a time from response timing.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from collections.abc import Callable
from functools import wraps

from flask import jsonify, request

LOG = logging.getLogger("i2cncit.auth")

TOKEN_HEADER = "Authorization"
ALT_TOKEN_HEADER = "X-Auth-Token"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def supplied_token() -> str:
    """Token presented by this request, from either accepted header."""
    header = request.headers.get(TOKEN_HEADER, "")
    if header[:7].lower() == "bearer ":
        return header[7:].strip()
    return request.headers.get(ALT_TOKEN_HEADER, "").strip()


def check_token(token: str) -> bool:
    """True when this request carries a valid token (or auth is disabled)."""
    if not token:
        return True
    presented = supplied_token()
    if not presented:
        return False
    return hmac.compare_digest(_digest(presented), _digest(token))


def operator_from_token(token: str) -> str:
    """Stable, non-reversible handle for the token in audit records."""
    if not token:
        return "anonymous"
    return f"key:{_digest(token)[:12]}"


def require_auth(view: Callable) -> Callable:
    """Reject a request without a valid token with a JSON 401."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if not check_token(_auth_token()):
            LOG.warning("Rejected unauthenticated %s %s", request.method, request.path)
            return jsonify({"error": "unauthorized"}), 401
        return view(*args, **kwargs)

    return wrapper


# The token is injected by the application factory rather than read from the
# environment here, so tests can run with a token without touching os.environ.
_AUTH_TOKEN = ""


def set_token(token: str) -> None:
    global _AUTH_TOKEN
    _AUTH_TOKEN = token


def _auth_token() -> str:
    return _AUTH_TOKEN


def auth_headers(token: str) -> dict[str, str]:
    """Headers used when this server acts as a client (dialing a bot)."""
    return {ALT_TOKEN_HEADER: token} if token else {}


__all__ = [
    "auth_headers",
    "check_token",
    "operator_from_token",
    "require_auth",
    "set_token",
    "supplied_token",
]
