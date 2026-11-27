"""Authentication for the HTTP API and the browser dashboard.

``require_auth`` guards every control endpoint. There is deliberately no
"local requests are trusted" bypass: with a token configured, the loopback
client must present it too, otherwise a local exploit of any other service on
the box becomes full C2 access.

Two ways in, both ending in the same check:

* **Bearer token** (``Authorization: Bearer ...`` or ``X-Auth-Token``) — what
  the CLI, the GUI and the agents use.
* **Signed session cookie** — what the browser dashboard uses, because a browser
  cannot set request headers on its own. The session holds a *digest* of the
  token, never the token itself: Flask signs cookies but does not encrypt them,
  so storing the raw value would hand it to anything that can read the cookie.

State-changing requests authenticated *by session* also need a per-session CSRF
token, since a cookie is sent automatically by the browser.

The comparison is constant-time over SHA-256 digests, so a token cannot be
recovered one character at a time from response timing.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from collections.abc import Callable
from functools import wraps

from flask import jsonify, request, session

LOG = logging.getLogger("i2cncit.auth")

TOKEN_HEADER = "Authorization"
ALT_TOKEN_HEADER = "X-Auth-Token"
CSRF_HEADER = "X-CSRF-Token"

SESSION_TOKEN_KEY = "key"       # digest of the token, never the token
SESSION_CSRF_KEY = "csrf"       # random, per session
SESSION_ISSUED_KEY = "iat"     # epoch seconds, for idle expiry
SESSION_METHOD_KEY = "method"   # how this session was established

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

# Default idle timeout for a browser session, in seconds.
SESSION_IDLE_TTL = 3600


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def supplied_token() -> str:
    """Token presented by this request, from either accepted header."""
    header = request.headers.get(TOKEN_HEADER, "")
    if header[:7].lower() == "bearer ":
        return header[7:].strip()
    return request.headers.get(ALT_TOKEN_HEADER, "").strip()


def matches(token: str, presented: str) -> bool:
    """Constant-time comparison of a presented value against ``token``."""
    if not token:
        return True
    if not presented:
        return False
    return hmac.compare_digest(_digest(presented), _digest(token))


def check_token(token: str) -> bool:
    """True when this request carries a valid bearer token (or auth is off)."""
    return matches(token, supplied_token())


def operator_from_token(token: str) -> str:
    """Stable, non-reversible handle for the token in audit records."""
    if not token:
        return "anonymous"
    return f"key:{_digest(token)[:12]}"


# --------------------------------------------------------------------------
# browser sessions
# --------------------------------------------------------------------------


def session_valid(token: str, now: float | None = None) -> bool:
    """True when this request carries a valid, unexpired dashboard session."""
    if not token:
        return False
    stored = session.get(SESSION_TOKEN_KEY, "")
    if not stored or not hmac.compare_digest(_digest(stored), _digest(_digest(token))):
        return False
    issued = session.get(SESSION_ISSUED_KEY)
    if not isinstance(issued, (int, float)):
        return False
    now = now if now is not None else time.time()
    return (now - issued) < SESSION_IDLE_TTL


def establish_session(token: str, method: str = "login") -> dict[str, str]:
    """Bind a valid token to a new session and return its CSRF token."""
    session.clear()
    session[SESSION_TOKEN_KEY] = _digest(token)
    session[SESSION_CSRF_KEY] = secrets.token_urlsafe(24)
    session[SESSION_ISSUED_KEY] = int(time.time())
    session[SESSION_METHOD_KEY] = method
    return {"csrf": session[SESSION_CSRF_KEY]}


def clear_session() -> None:
    session.clear()


def csrf_token() -> str:
    """The CSRF token for this browser session, if one exists."""
    return session.get(SESSION_CSRF_KEY, "")


def csrf_ok() -> bool:
    """True when this request carries this session's CSRF token.

    Only checked for requests authenticated by session: a bearer token cannot
    be attached by a cross-site form, so those need no extra protection.
    """
    presented = request.headers.get(CSRF_HEADER, "")
    expected = csrf_token()
    if not presented or not expected:
        return False
    return hmac.compare_digest(presented, expected)


def authed(token: str) -> bool:
    """True when the request is allowed through, by token or by session."""
    if check_token(token):
        return True
    if not session_valid(token):
        return False
    # A session is proven by a cookie the browser attaches automatically, so a
    # state-changing call must also carry this session's CSRF token.
    return not (request.method.upper() in STATE_CHANGING and not csrf_ok())


def auth_method(token: str) -> str:
    """How this request proved itself, for logs and audit records."""
    if check_token(token):
        return "token"
    if session_valid(token):
        return "session"
    return "none"


def require_auth(view: Callable) -> Callable:
    """Reject a request without a valid token or session with a JSON 401."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if not authed(_auth_token()):
            LOG.warning(
                "Rejected unauthenticated %s %s", request.method, request.path
            )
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


def configured_token() -> str:
    """The token the server was started with (never logged or rendered)."""
    return _AUTH_TOKEN


def auth_headers(token: str) -> dict[str, str]:
    """Headers used when this server acts as a client (dialing a bot)."""
    return {ALT_TOKEN_HEADER: token} if token else {}


__all__ = [
    "ALT_TOKEN_HEADER",
    "CSRF_HEADER",
    "SESSION_IDLE_TTL",
    "SESSION_ISSUED_KEY",
    "auth_headers",
    "configured_token",
    "auth_method",
    "authed",
    "check_token",
    "clear_session",
    "csrf_ok",
    "csrf_token",
    "establish_session",
    "matches",
    "operator_from_token",
    "require_auth",
    "session_valid",
    "set_token",
    "supplied_token",
]