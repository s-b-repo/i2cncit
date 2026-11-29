"""Flask application factory and start-up."""

from __future__ import annotations

import logging
import os
import ssl
import threading
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from . import auth as auth_mod
from . import forum as forum_mod
from .audit import AuditLog
from .botcomms import BotClient, close_pools
from .config import Settings
from .crypto import CryptoError, KeyManager
from .db import Database, DatabaseError
from .errors import ValidationError
from .forum import ForumError, validate_board
from .forum_federation import FederationError, sync_peer
from .forum_store import ForumStore
from .i2p import I2PRouter
from .operators import OperatorStore
from .ratelimit import RateLimiter, rate_limited
from .scope import EngagementScope, ScopeDecision
from .storage import CommandStore, RosterStore, touch
from .validation import (
    normalize_command,
    normalize_identifier,
    split_host_port,
    validate_addr,
)
from .webui import bp as webui_bp

LOG = logging.getLogger("i2cncit.pcnc")

BROADCAST_KEY = "*"
STORE_VERSION = 3


class Services:
    """Everything the routes need, built once and reused."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.roster = RosterStore(
            settings.bot_file,
            settings.shared_dir,
            max_entries=settings.max_bot_entries,
            max_shared_file=settings.max_shared_file,
            max_line=settings.max_line,
        )
        self.commands = CommandStore(settings.command_file)
        self.audit = AuditLog(
            settings.audit_file,
            operator=settings.operator,
            fsync=settings.audit_fsync,
        )
        self.scope = EngagementScope(
            settings.scope_file, required=settings.scope_required
        )
        self.bots = BotClient(settings, scope=self.scope, audit=self.audit)
        self.i2p = I2PRouter(
            settings.i2p_router,
            http_proxy=settings.i2p_http_proxy,
            auth=settings.i2p_router_auth,
            timeout=settings.http_timeout,
        )
        self.command_limit = RateLimiter(settings.command_rate_limit, window=60.0)
        self.poll_limit = RateLimiter(settings.poll_rate_limit, window=60.0)

        # Operator identities, API tokens and sessions. Optional: with the
        # database disabled the shared C2_TOKEN keeps working exactly as before
        # and there is no operator login to offer.
        self.store: OperatorStore | None = None
        self.database: Database | None = None
        self.key_manager: KeyManager | None = None
        # The findings board needs the key manager for sealed identity secrets,
        # so it is created alongside the store.
        self.forum = None
        if settings.db_enabled:
            try:
                self._open_database()
            except (DatabaseError, CryptoError) as exc:
                if settings.db_required:
                    raise
                LOG.error(
                    "Operator database unavailable (%s); continuing with the "
                    "shared token only. Run 'cli.py db init' to create it.",
                    exc,
                )
                self._close_database()

    def _open_database(self) -> None:
        self.database = Database(self.settings.db_file)
        self.database.migrate()
        self.key_manager = self.database.key_manager()
        self.store = OperatorStore(self.database, self.key_manager)
        self.forum = ForumStore(self.database, self.key_manager)

    def _close_database(self) -> None:
        if self.database is not None:
            self.database.close()
        self.database = None
        self.key_manager = None
        self.store = None

    @property
    def operators_ready(self) -> bool:
        return self.store is not None

    def init_state(self) -> None:
        """Create the working files and directories on first run."""
        try:
            self.settings.shared_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            LOG.error("Could not create %s: %s", self.settings.shared_dir.name, exc)
        touch(self.settings.bot_file, "")
        touch(
            self.settings.command_file,
            '{"version": 3, "commands": {}, "seq": {}}\n',
        )
        touch(
            self.settings.magnet_file,
            "# One magnet link per line. Shared .txt rosters land in shared_bots/.\n",
        )

    def close(self) -> None:
        close_pools()


def create_app(
    settings: Settings | None = None, *, init_state: bool = True
) -> tuple[Flask, Services]:
    """Build the Flask app and its services."""
    settings = settings or Settings.from_env()
    services = Services(settings)
    auth_mod.configure(
        token=settings.token,
        operator_store=services.store,
    )
    if init_state:
        services.init_state()

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = settings.body_max_bytes
    app.extensions["pcnc"] = services
    configure_sessions(app, settings)

    # -- plumbing --------------------------------------------------------

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        # The dashboard needs its own same-origin assets, so it cannot inherit
        # the API's "nothing at all" policy.
        if request.path.startswith("/ui/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; form-action 'self'; base-uri 'none'; "
                "frame-ancestors 'none'"
            )
        else:
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'")
        return response

    @app.errorhandler(HTTPException)
    def _http_error(error: HTTPException):
        return jsonify({"error": error.name or "error"}), error.code

    @app.errorhandler(Exception)
    def _unhandled(error: Exception):  # pragma: no cover - safety net
        LOG.exception("Unhandled error: %s", error)
        return jsonify({"error": "internal error"}), 500

    def json_body() -> dict[str, Any]:
        body = request.get_json(silent=True)
        return body if isinstance(body, dict) else {}

    def record(
        action: str,
        *,
        target: str | None = None,
        allowed: bool | None = None,
        result: str | None = None,
        detail: str | None = None,
        **fields: Any,
    ) -> None:
        services.audit.record(
            action,
            actor=services.settings.operator,
            target=target,
            allowed=allowed,
            result=result,
            detail=detail,
            **fields,
        )

    # -- routes ----------------------------------------------------------

    @app.route("/")
    def index():
        return jsonify(
            {
                "service": "i2cncit-pcnc",
                "auth_required": services.settings.auth_enabled,
                "store_version": STORE_VERSION,
                "scope_enforced": services.settings.scope_required,
            }
        )

    @app.route("/check")
    @auth_mod.require_auth
    def check():
        scope = services.scope.describe()
        engagement = scope.get("engagement") or {}
        return jsonify(
            {
                "i2p_ok": services.i2p.ready(),
                "i2p_reachable": services.i2p.reachable(),
                "magnet_file_found": services.settings.magnet_file.exists(),
                "magnet_links": len(parse_magnets(services)),
                "shared_bots_folder": services.settings.shared_dir.exists(),
                "bots_total": services.roster.count(),
                "auth_required": services.settings.auth_enabled,
                "scope_loaded": scope["loaded"],
                "scope_error": scope["error"],
                "engagement": engagement.get("id"),
                "engagement_expired": engagement.get("expired"),
            }
        )

    @app.route("/bots")
    @auth_mod.require_auth
    def bots():
        return jsonify(services.roster.merged())

    @app.route("/scope")
    @auth_mod.require_auth
    def scope_route():
        return jsonify(services.scope.describe())

    @app.route("/audit")
    @auth_mod.require_auth
    def audit_route():
        try:
            limit = int(request.args.get("limit", "20"))
        except ValueError:
            limit = 20
        return jsonify({"records": services.audit.tail(max(1, min(limit, 500)))})

    @app.route("/heartbeat")
    @rate_limited(services.poll_limit, "heartbeat")
    @auth_mod.require_auth
    def heartbeat_route():
        allowed, denied = services.scope.classify(services.roster.merged())
        alive = services.bots.scan_alive(allowed)
        record(
            "heartbeat",
            target="roster",
            result=f"{len(alive)} alive",
            out_of_scope=len(denied),
        )
        return jsonify({"alive": alive, "count": len(alive), "out_of_scope": denied})

    @app.route("/getcmd/<botid>")
    @rate_limited(services.poll_limit, "getcmd")
    @auth_mod.require_auth
    def get_cmd(botid: str):
        try:
            bot_id = normalize_identifier(botid, "botid")
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        # A per-bot command is scoped like everything else: without this, any
        # authenticated caller could read the command queued for a host outside
        # the engagement, which turns /getcmd into an out-of-scope data source.
        # The broadcast queue stays available to any bot, because it is meant to
        # reach every bot that polls.
        cmd, owner, seq = services.commands.lookup(bot_id, BROADCAST_KEY)
        # The same decision /sendcmd used, which is roster-aware: a bot that
        # registered from an in-scope address may be commanded by its
        # identifier. Checking the identifier alone here refused a bot that had
        # legitimately been sent a command.
        decision = bot_target_decision(services, bot_id)
        if owner == bot_id and decision.denied:
            record(
                "getcmd_denied",
                target=bot_id,
                allowed=False,
                result="out of scope",
                detail=decision.reason,
            )
            return (
                jsonify(
                    {
                        "error": "bot out of engagement scope",
                        "reason": decision.reason,
                    }
                ),
                403,
            )
        return jsonify(
            {"botid": bot_id, "cmd": cmd, "owner": owner, "id": f"{owner}:{seq}"}
        )

    @app.route("/register", methods=["POST"])
    @rate_limited(services.poll_limit, "register")
    @auth_mod.require_auth
    def register_route():
        body = json_body()
        try:
            bot_id = normalize_identifier(body.get("botid"), "botid")
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        addr = registration_address(body, services)
        if addr is not None:
            decision = services.scope.decide(addr)
            if decision.denied:
                # Refuse a bot reporting it is outside the engagement. This is
                # what keeps an unauthorised host off the roster.
                record(
                    "register_denied",
                    target=addr,
                    allowed=False,
                    result="out of scope",
                    detail=decision.reason,
                    botid=bot_id,
                )
                return (
                    jsonify(
                        {
                            "error": "target out of engagement scope",
                            "reason": decision.reason,
                        }
                    ),
                    403,
                )

        services.roster.register(bot_id, addr)
        record(
            "register",
            target=addr or bot_id,
            allowed=True,
            result="registered",
            botid=bot_id,
        )
        return jsonify({"status": "registered", "botid": bot_id, "addr": addr})

    def bot_target_decision(services: Services, bot_id: str):
        """Is this bot a legitimate command target?

        Scope is enforced where a host enters the system: at registration and
        again at dial time. A bot that reached the roster that way may be
        commanded by its identifier, which is a hostname rather than an
        address and therefore not CIDR-checkable. Anything else falls back to
        the scope decision, so an invented bot id still cannot be commanded.
        """
        if bot_id in services.roster.merged():
            return ScopeDecision(True, "registered bot")
        return services.scope.decide(bot_id)

    @app.route("/sendcmd", methods=["POST"])
    @rate_limited(services.command_limit, "sendcmd")
    @auth_mod.require_auth
    def send_cmd():
        body = json_body()
        try:
            bot_id = normalize_identifier(body.get("botid"), "botid")
            cmd = normalize_command(body.get("cmd"), services.settings.cmd_max_len)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        decision = bot_target_decision(services, bot_id)
        if decision.denied:
            record(
                "sendcmd_denied",
                target=bot_id,
                allowed=False,
                result="out of scope",
                detail=decision.reason,
            )
            return (
                jsonify(
                    {"error": "bot out of engagement scope", "reason": decision.reason}
                ),
                403,
            )

        services.commands.set(bot_id, cmd)
        record(
            "sendcmd",
            target=bot_id,
            allowed=True,
            result="queued",
            detail=f"{len(cmd)} bytes",
        )
        return jsonify({"status": "Command set.", "botid": bot_id})

    @app.route("/runall", methods=["POST"])
    @rate_limited(services.command_limit, "runall")
    @auth_mod.require_auth
    def runall():
        try:
            cmd = normalize_command(
                json_body().get("cmd"), services.settings.cmd_max_len
            )
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        services.commands.set(BROADCAST_KEY, cmd)
        record(
            "runall",
            target="*",
            allowed=True,
            result="broadcast queued",
            detail=f"{len(cmd)} bytes",
        )
        return jsonify(
            {"status": "Broadcast command queued.", "broadcast": BROADCAST_KEY}
        )

    @app.route("/broadcast", methods=["POST"])
    @rate_limited(services.command_limit, "broadcast")
    @auth_mod.require_auth
    def broadcast_cmd():
        try:
            cmd = normalize_command(
                json_body().get("cmd"), services.settings.cmd_max_len
            )
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        allowed, denied = services.scope.classify(services.roster.merged())
        sent, failures = services.bots.broadcast(allowed, cmd)
        record(
            "broadcast",
            target="roster",
            allowed=True,
            result=f"{sent}/{len(allowed)} sent",
            out_of_scope=len(denied),
        )
        return jsonify(
            {
                "sent": sent,
                "total": len(allowed),
                "failed": failures,
                "out_of_scope": denied,
            }
        )

    @app.route("/clearcmd", methods=["POST"])
    @rate_limited(services.command_limit, "clearcmd")
    @auth_mod.require_auth
    def clear_cmd():
        body = json_body()
        target = body.get("botid") or BROADCAST_KEY
        if target != BROADCAST_KEY:
            try:
                target = normalize_identifier(target, "botid")
            except ValidationError as exc:
                return jsonify({"error": str(exc)}), 400
        cleared = services.commands.clear(target)
        record(
            "clearcmd",
            target=target,
            allowed=True,
            result="cleared" if cleared else "nothing queued",
        )
        return jsonify({"cleared": cleared, "target": target})

    @app.route("/queue")
    @auth_mod.require_auth
    def queue():
        return jsonify(services.commands.queued(BROADCAST_KEY))

    # -- federated findings board ---------------------------------------

    @app.route("/forum/boards")
    @auth_mod.require_auth
    def forum_boards():
        """Boards this node hosts. What a peer pulls first."""
        if services.forum is None:
            return jsonify({"error": "forum unavailable"}), 503
        return jsonify({"boards": services.forum.boards()})

    @app.route("/forum/boards/<board>")
    @auth_mod.require_auth
    def forum_board(board: str):
        """Posts on one board, oldest first, skipping ones a caller has."""
        if services.forum is None:
            return jsonify({"error": "forum unavailable"}), 503
        try:
            name = validate_board(board)
        except ForumError as exc:
            return jsonify({"error": str(exc)}), 400
        since = request.args.get("since", "")
        # Honour the caller's limit: a syncing peer asks for a batch size (the
        # federation client sends limit=500), and ignoring it capped every pull
        # at the store's 200 default, so a board's tail past 200 posts could
        # never be served. Clamped to the store's own maximum.
        try:
            limit = int(request.args.get("limit", "500"))
        except ValueError:
            limit = 500
        limit = max(1, min(limit, 1000))
        posts = services.forum.board_posts(name, limit=limit, since_hash=since)
        return jsonify({"board": name, "posts": posts})

    @app.route("/forum/posts", methods=["POST"])
    @rate_limited(services.command_limit, "forum-post")
    @auth_mod.require_auth
    def forum_post():
        """Author a post as one of the identities this node holds.

        Solving the proof of work happens here, in the request, so the operator
        waits for the hash search. That is deliberate: it keeps the agent and the
        dashboard from needing the private key at all.
        """
        if services.forum is None:
            return jsonify({"error": "forum unavailable"}), 503
        body = json_body()
        try:
            board = validate_board(body.get("board", ""))
            text = body.get("body", "")
            address = body.get("author", "")
            if not isinstance(address, str):
                address = ""
        except ForumError as exc:
            return jsonify({"error": str(exc)}), 400
        if not isinstance(text, str) or not text.strip():
            return jsonify({"error": "a body is required"}), 400

        identities = services.forum.list_identities()
        if not identities:
            return jsonify({"error": "no local identity to post as"}), 400
        # Default to the first local identity; an explicit one must be ours.
        chosen = address or identities[0]["address"]
        if chosen not in {i["address"] for i in identities}:
            return jsonify({"error": "that identity is not stored locally"}), 400
        if len(text.encode("utf-8")) > forum_mod.MAX_POST_BYTES:
            return jsonify({"error": "body too large"}), 400

        try:
            post = services.forum.author_post(
                text,
                chosen,
                board=board,
                difficulty=services.settings.forum_difficulty,
            )
        except ForumError as exc:
            return jsonify({"error": str(exc)}), 400
        record(
            "forum_post", target=board, allowed=True, result=f"posted as {chosen[:12]}…"
        )
        return jsonify(post.as_dict)

    @app.route("/forum/peers")
    @auth_mod.require_auth
    def forum_peers():
        if services.forum is None:
            return jsonify({"error": "forum unavailable"}), 503
        return jsonify({"peers": services.forum.peers()})

    @app.route("/forum/follows")
    @auth_mod.require_auth
    def forum_follows():
        if services.forum is None:
            return jsonify({"error": "forum unavailable"}), 503
        return jsonify({"follows": services.forum.follows()})

    @app.route("/forum/sync", methods=["POST"])
    @rate_limited(services.command_limit, "forum-sync")
    @auth_mod.require_auth
    def forum_sync():
        """Pull from every configured peer now, instead of waiting for the loop."""
        if services.forum is None:
            return jsonify({"error": "forum unavailable"}), 503
        summary = sync_forum(services)
        record(
            "forum_sync",
            target="peers",
            allowed=True,
            result=f"{summary['accepted']} accepted",
        )
        return jsonify(summary)

    app.register_blueprint(webui_bp)

    return app, services


def configure_sessions(app: Flask, settings: Settings) -> None:
    """Session-cookie hardening for the dashboard.

    ``SECRET_KEY`` signs the session cookie, so it must come from
    ``C2_SECRET_KEY`` in any deployment that matters; without one a per-process
    secret is generated and sessions silently die on restart, which is safe but
    inconvenient. Flask signs cookies but does not encrypt them, which is why
    the session stores a digest of the token rather than the token itself.
    """
    configured = os.environ.get("C2_SECRET_KEY", "").strip()
    if not configured:
        key_file = os.environ.get("C2_SECRET_KEY_FILE", "").strip()
        if key_file:
            try:
                configured = Path(key_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                LOG.error("Could not read C2_SECRET_KEY_FILE: %s", exc)
    if configured:
        app.secret_key = configured.encode("utf-8")
    else:
        app.secret_key = os.urandom(32)
        LOG.warning(
            "C2_SECRET_KEY is not set: dashboard sessions will not survive a "
            "restart. Set it for any deployment that matters."
        )

    app.config.update(
        SESSION_COOKIE_NAME="i2cncit_ui",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        # Only mark the cookie Secure over TLS; on plain HTTP it would never
        # be sent and the dashboard would be unusable.
        SESSION_COOKIE_SECURE=settings.tls_enabled,
        PERMANENT_SESSION_LIFETIME=auth_mod.SESSION_IDLE_TTL,
    )


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def registration_address(body: dict[str, Any], services: Services) -> str | None:
    """Best address for a self-registered bot.

    The socket peer is the host because that is what this C2 can actually
    reach; the port comes from the agent's report of where it listens.
    Operators behind a reverse proxy set ``C2_REGISTER_REMOTE_ADDR=0`` and
    pass an explicit ``addr``.
    """
    settings = services.settings
    if not settings.auto_register_remote_addr:
        return validate_addr(body.get("addr"), settings.allowed_ports)

    host = (request.remote_addr or "").strip()
    if not host:
        return None

    port = 80
    reported = body.get("addr")
    if isinstance(reported, str) and ":" in reported:
        try:
            reported_clean = normalize_identifier(reported, "addr")
        except ValidationError:
            reported_clean = None
        if reported_clean:
            _host, parsed = split_host_port(reported_clean)
            if parsed in settings.allowed_ports:
                port = parsed
    if ":" in host and not host.startswith("["):  # bare IPv6 literal
        host = f"[{host}]"
    return host if port == 80 else f"{host}:{port}"


MAGNET_FILE_MAX_BYTES = 1024 * 1024  # 1 MiB of magnet links is ~16k entries


def parse_magnets(services: Services) -> list[str]:
    """Magnet links from the configured file, de-duplicated, capped in length.

    Only the first ``MAGNET_FILE_MAX_BYTES`` are read: the sync loop runs this
    every pass, and an unbounded read of a file an operator (or a shared drive)
    can inflate turns a passive file into a memory/CPU cost per interval.
    """
    path = services.settings.magnet_file
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAGNET_FILE_MAX_BYTES).decode("utf-8", "replace")
    except OSError:
        return []
    magnets: list[str] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or len(line) > 2048:
            continue
        if line.lower().startswith("magnet:") and line not in magnets:
            magnets.append(line)
    return magnets


# --------------------------------------------------------------------------
# start-up
# --------------------------------------------------------------------------


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )


def resolve_bind_address(host: str, token: str, allow_insecure: bool = False) -> str:
    """Never expose control endpoints publicly without a configured token."""
    if host in {"", "0.0.0.0", "::"} and not token and not allow_insecure:
        LOG.warning(
            "No C2_TOKEN configured: refusing to bind to %s. Use C2_HOST=127.0.0.1 "
            "for local-only use, set C2_TOKEN, or set C2_ALLOW_INSECURE=1 to override.",
            host,
        )
        return "127.0.0.1"
    return host


def allow_insecure_override() -> bool:
    value = os.environ.get("C2_ALLOW_INSECURE", "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def tls_context(settings: Settings) -> ssl.SSLContext | None:
    if not settings.tls_enabled:
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=settings.tls_cert, keyfile=settings.tls_key)
    return context


def sync_forum(services: Services) -> dict[str, Any]:
    """Pull posts from every configured peer.

    Each peer is dialled only if it was added by hand, and only the boards it
    was added for are fetched, which is what keeps federation explicit. Errors
    are collected rather than aborting the pass, so one dead peer does not stop
    the others.
    """
    summary = {"peers": 0, "accepted": 0, "refused": 0, "errors": []}
    if services.forum is None:
        return summary
    difficulty = services.settings.forum_difficulty
    for peer in services.forum.peers():
        if not peer.get("auto_sync"):
            continue
        summary["peers"] += 1
        try:
            result = sync_peer(
                services.forum,
                peer,
                difficulty=difficulty,
                i2p_proxy=services.settings.i2p_http_proxy,
                token=services.settings.token,
                allow_private=services.settings.allow_private_targets,
                allowed_ports=services.settings.allowed_ports,
            )
        except FederationError as exc:
            summary["errors"].append(f"{peer['address']}: {exc}")
            services.forum.record_sync(peer["address"], str(exc))
            continue
        summary["accepted"] += result["accepted"]
        summary["refused"] += result["refused"]
        summary["errors"].extend(result.get("errors", []))
        services.forum.record_sync(peer["address"])
    return summary


def sync_loop(services: Services) -> None:
    """Background pass: refresh the roster, I2P torrents, peers and the audit log."""
    settings = services.settings
    while True:
        try:
            services.scope.reload()
            services.roster.reload()
            if services.roster.persist(services.roster.merged()):
                LOG.info("Roster updated: %d bots", services.roster.count())
            forum_summary = sync_forum(services)
            if forum_summary["accepted"]:
                LOG.info(
                    "Federated %d new posts from %d peers",
                    forum_summary["accepted"],
                    forum_summary["peers"],
                )
            for magnet in parse_magnets(services):
                if magnet in services.i2p.added():
                    continue
                if services.i2p.cooling_down():
                    # A router that just failed is not retried magnet by
                    # magnet on every pass: one cooldown covers the whole set,
                    # so a dead router costs one failure, not N timeouts.
                    LOG.debug("i2p router cooling down; skipping magnet pass")
                    break
                result = services.i2p.add_magnet(magnet)
                if result.ok:
                    LOG.info("Added torrent: %s", magnet)
                else:
                    LOG.warning("Could not add magnet (%s): %s", result.detail, magnet)
            services.audit.rotate()
        except Exception:  # the sync loop must never die
            LOG.exception("Roster sync failed")
        time.sleep(settings.i2p_sync_interval)


def log_startup(services: Services) -> None:
    settings = services.settings
    LOG.info("Operator: %s", settings.operator)
    # Say what the real posture is: with no shared token *and* no accounts the
    # API is open, but with accounts it is not, and a start-up log claiming
    # "unauthenticated" in that case is misleading.
    if services.settings.auth_enabled:
        LOG.info("C2_TOKEN configured: control endpoints require authentication.")
    elif services.store is not None:
        LOG.warning(
            "C2_TOKEN is not set, but operator accounts exist: control endpoints "
            "require an operator API token or a dashboard session. Set C2_TOKEN "
            "only if you want a shared root credential."
        )
    else:
        LOG.warning(
            "No C2_TOKEN and no operator accounts: control endpoints are "
            "unauthenticated and the API is open. Set C2_TOKEN, or create an "
            "operator, before exposing this server."
        )
    if not services.scope.loaded():
        LOG.warning("Engagement scope not loaded: %s", services.scope.error)
        if services.settings.scope_required:
            LOG.warning(
                "Scope enforcement is ON: outbound calls will be refused until a "
                "valid scope file exists at %s",
                services.settings.scope_file,
            )
    else:
        engagement = services.scope.engagement()
        if engagement is not None:
            LOG.info(
                "Engagement %s for %s (authorized by %s)",
                engagement.id,
                engagement.client,
                engagement.authorized_by,
            )
    if not services.settings.tls_enabled:
        LOG.warning("Plain HTTP: set C2_TLS_CERT/C2_TLS_KEY or front the C2 with TLS.")


def run(settings: Settings | None = None) -> None:
    """Start the server (blocking)."""
    settings = settings or Settings.from_env()
    configure_logging(settings.log_level)
    app, services = create_app(settings)
    log_startup(services)

    if not services.i2p.reachable():
        LOG.warning(
            "I2P router unreachable at %s; roster sharing is inactive.",
            settings.i2p_router,
        )
    elif not services.i2p.wait_ready(settings.i2p_wait_ready):
        LOG.warning(
            "I2P router is up but not ready after %.0fs; roster sharing will start "
            "on the next sync pass.",
            settings.i2p_wait_ready,
        )

    threading.Thread(target=sync_loop, args=(services,), daemon=True).start()

    scheme = "https" if settings.tls_enabled else "http"
    bind = resolve_bind_address(
        services.settings.host, services.settings.token, allow_insecure_override()
    )
    LOG.info("C2 running on %s://%s:%s", scheme, bind, services.settings.port)
    app.run(
        host=bind,
        port=services.settings.port,
        ssl_context=tls_context(settings) if scheme == "https" else None,
    )


__all__ = ["Services", "create_app", "run"]
