"""Authentication for the HTTP API and the browser dashboard.

``require_auth`` guards every control endpoint. There is deliberately no
"local requests are trusted" bypass: with any credential configured, the
loopback client must present it too, otherwise a local exploit of any other
service on the box becomes full C2 access.

Three ways in, all ending in one check and all attributed in the audit trail:

* **Shared token** — ``C2_TOKEN``, the historical credential. Unchanged, and
  still the only thing the agents and the CLI/GUI need if you run it that way.
* **Per-operator API token** — issued through :mod:`i2cncit.operators`, stored
  as an argon2id digest, individually revocable and expirable. Used exactly like
  the shared token by any bearer-token client.
* **Browser session** — an opaque random id in a cookie and a row in the
  database, so it can be revoked. Cookies the browser sends automatically, so
  state-changing calls from a session must also carry that session's CSRF
  token; bearer tokens are exempt, as a cross-site form cannot set a header.

The shared token is a single root credential, so it is given the ``admin`` role.
Revoking it is a matter of unsetting the environment variable and restarting.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from collections.abc import Callable
from dataclasses import dataclass
from functools import wraps

from flask import g, jsonify, request

LOG = logging.getLogger("i2cncit.auth")

TOKEN_HEADER = "Authorization"
ALT_TOKEN_HEADER = "X-Auth-Token"
CSRF_HEADER = "X-CSRF-Token"

# The cookie holds only this opaque session id; everything else is a row in the
# database. A signed cookie holding a digest would still be valid until it
# expired no matter what the operator did.
SESSION_COOKIE_NAME = "i2cncit_ui"

# Roles, least privilege first. A token or an operator may be either.
ROLES = {"operator", "admin"}

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

# Default session lifetime, in minutes.
SESSION_TTL_MINUTES = 60

# Methods that bypass CSRF, because they cannot be forged cross-site.
BROWSER_METHODS = {"session"}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def supplied_token() -> str:
    """Token presented by this request, from either accepted header."""
    header = request.headers.get(TOKEN_HEADER, "")
    if header[:7].lower() == "bearer ":
        return header[7:].strip()
    return request.headers.get(ALT_TOKEN_HEADER, "").strip()


def shared_token_active() -> bool:
    """True when the shared ``C2_TOKEN`` is usable as a credential.

    An empty shared token is not a credential. With **no** operator store that
    means auth is off, which is documented and warned about at start-up. With an
    operator store it must not let everything through: the operators are the
    credentials then, and whatever they grant belongs to them, not to whoever
    typed nothing. This is the difference between "no login configured" and
    "unauthenticated C2 sitting next to a full account database".
    """
    return bool(_AUTH_TOKEN) or _OPERATOR_STORE is None


def matches(token: str, presented: str) -> bool:
    """Constant-time comparison of a presented value against ``token``.

    An empty ``token`` only passes when auth is genuinely off; see
    :func:`shared_token_active`.
    """
    if not token:
        return shared_token_active()
    if not presented:
        return False
    return hmac.compare_digest(_digest(presented), _digest(token))


def check_token(token: str) -> bool:
    """True when this request carries the configured shared token (or auth off)."""
    return matches(token, supplied_token())


def operator_from_token(token: str) -> str:
    """Stable, non-reversible handle for a token in audit records."""
    if not token:
        return "anonymous"
    return f"key:{_digest(token)[:12]}"


# --------------------------------------------------------------------------
# what a request proved
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthContext:
    """How this request authenticated, and who it is as a result.

    ``role`` drives authorisation on the endpoints that need it; ``label`` is
    the safe name written to the audit trail.
    """

    method: str  # none | shared_token | api_token | session
    role: str  # operator | admin
    operator_id: int | None = None
    operator_username: str | None = None
    session_id: str | None = None
    token_id: int | None = None
    pending_totp: bool = False

    @property
    def authenticated(self) -> bool:
        return self.method not in ("", "none")

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def label(self) -> str:
        if self.operator_username:
            return self.operator_username
        if self.method == "shared_token":
            return "shared-token"
        if self.method == "api_token":
            return f"token:{self.token_id}"
        return "anonymous"

    @property
    def needs_totp(self) -> bool:
        """A session that has passed the password step but not the second factor."""
        return self.method == "session" and self.pending_totp


ANONYMOUS = AuthContext(method="none", role="operator")


# --------------------------------------------------------------------------
# wiring
# --------------------------------------------------------------------------

_AUTH_TOKEN = ""
_OPERATOR_STORE = None  # OperatorStore | None


def configure(token: str = "", operator_store=None) -> None:
    """Inject the configured token and (optionally) the operator store."""
    global _AUTH_TOKEN, _OPERATOR_STORE
    _AUTH_TOKEN = token
    _OPERATOR_STORE = operator_store


def set_token(token: str) -> None:
    """Backwards-compatible alias for :func:`configure`."""
    configure(token=token, operator_store=_OPERATOR_STORE)


def _auth_token() -> str:
    return _AUTH_TOKEN


def configured_token() -> str:
    """The shared token the server was started with (never logged/rendered)."""
    return _AUTH_TOKEN


def auth_headers(token: str) -> dict[str, str]:
    """Headers used when this server acts as a client (dialing a bot)."""
    return {ALT_TOKEN_HEADER: token} if token else {}


def has_operator_store() -> bool:
    return _OPERATOR_STORE is not None


# --------------------------------------------------------------------------
# resolution
# --------------------------------------------------------------------------


def session_id_from_cookie() -> str:
    return request.cookies.get(SESSION_COOKIE_NAME, "")


def resolve() -> AuthContext:
    """Resolve this request to exactly one auth context.

    Order matters: the shared token wins, then a per-operator API token, then a
    browser session. The shared token is root, so it must not be shadowed by an
    expired session cookie left in a browser on the same box.
    """
    token = _AUTH_TOKEN

    # 1. The configured shared token. With no shared token *and* no operator
    #    store, auth is simply off and everything is allowed through.
    if not _OPERATOR_STORE and not token:
        # No operator accounts AND no shared token: nothing has been configured
        # as a credential, so auth is off (documented, warned about at start-up).
        # A configured token with no operator store is the flat-token
        # deployment the docs recommend -- the check below is its only gate, so
        # this early return must not swallow it.
        return AuthContext(method="shared_token", role="admin")
    if token and check_token(token):
        return AuthContext(method="shared_token", role="admin")

    # 2. A per-operator API token.
    presented = supplied_token()
    if presented and _OPERATOR_STORE is not None:
        resolved = _OPERATOR_STORE.resolve_token(presented)
        if resolved is not None:
            api_token, operator = resolved
            _OPERATOR_STORE.touch_token(api_token.id)
            return AuthContext(
                method="api_token",
                role=api_token.role,
                operator_id=operator.id,
                operator_username=operator.username,
                token_id=api_token.id,
            )

    # 3. A browser session.
    if _OPERATOR_STORE is not None:
        session_id = session_id_from_cookie()
        if session_id:
            db_session = _OPERATOR_STORE.live_session(session_id)
            if db_session is not None:
                _OPERATOR_STORE.touch_session(session_id)
                # A *pending* session is password-accepted-but-unproven, and
                # may look at nothing until the second factor completes. A
                # session with no operator is not pending: it is a shared-token
                # session, which is fully active and root.
                if db_session.pending_totp:
                    return AuthContext(
                        method="session",
                        role="operator",
                        operator_id=db_session.operator_id,
                        session_id=session_id,
                        pending_totp=True,
                    )
                operator = (
                    _OPERATOR_STORE.get_operator_by_id(db_session.operator_id)
                    if db_session.operator_id
                    else None
                )
                if operator is not None and operator.disabled:
                    return ANONYMOUS
                return AuthContext(
                    method="session",
                    role=operator.role if operator else "admin",
                    operator_id=operator.id if operator else None,
                    operator_username=operator.username if operator else "shared-token",
                    session_id=session_id,
                )

    return ANONYMOUS


def csrf_ok(context: AuthContext | None = None) -> bool:
    """True when a session-authenticated write carries its CSRF token.

    Only checked for requests authenticated by session: a bearer token cannot
    be attached by a cross-site form, so those need no extra protection.
    """
    context = context or resolve()
    if context.method not in BROWSER_METHODS or not context.session_id:
        return True
    if request.method.upper() not in STATE_CHANGING:
        return True
    presented = request.headers.get(CSRF_HEADER, "")
    expected = _csrf_for_session(context.session_id)
    if not presented or not expected:
        return False
    return hmac.compare_digest(presented, expected)


def _csrf_for_session(session_id: str) -> str:
    if _OPERATOR_STORE is None:
        return ""
    session = _OPERATOR_STORE.get_session(session_id)
    return session.csrf_token if session else ""


def csrf_token() -> str:
    """The CSRF token for this browser session, if one exists."""
    context = resolve()
    if context.method != "session" or not context.session_id:
        return ""
    return _csrf_for_session(context.session_id)


def authed() -> bool:
    """True when this request is allowed through."""
    context = resolve()
    if not context.authenticated:
        return False
    if context.needs_totp:
        return False
    return csrf_ok(context)


def auth_method() -> str:
    """How this request proved itself, for logs and audit records."""
    return resolve().method


def require_auth(view: Callable) -> Callable:
    """Reject a request without a valid credential with a JSON 401."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        context = resolve()
        if not context.authenticated or context.needs_totp:
            LOG.warning("Rejected unauthenticated %s %s", request.method, request.path)
            return jsonify({"error": "unauthorized"}), 401
        if not csrf_ok(context):
            LOG.warning(
                "Rejected %s %s: missing or wrong CSRF token",
                request.method,
                request.path,
            )
            return jsonify({"error": "csrf"}), 403
        # Attached so the audit trail can name the operator per action.
        g.auth = context
        return view(*args, **kwargs)

    return wrapper


def current_context() -> AuthContext:
    """The context resolved by ``require_auth``, or a fresh resolution."""
    return getattr(g, "auth", None) or resolve()


def audit_label() -> str:
    """Who to attribute this action to in the audit trail."""
    return current_context().label


# --------------------------------------------------------------------------
# compatibility helpers
# --------------------------------------------------------------------------

SESSION_IDLE_TTL = SESSION_TTL_MINUTES * 60


__all__ = [
    "ALT_TOKEN_HEADER",
    "ANONYMOUS",
    "AuthContext",
    "CSRF_HEADER",
    "ROLES",
    "SESSION_COOKIE_NAME",
    "SESSION_IDLE_TTL",
    "SESSION_TTL_MINUTES",
    "audit_label",
    "auth_headers",
    "auth_method",
    "authed",
    "configure",
    "configured_token",
    "csrf_ok",
    "csrf_token",
    "current_context",
    "matches",
    "operator_from_token",
    "require_auth",
    "resolve",
    "session_id_from_cookie",
    "set_token",
    "supplied_token",
]
