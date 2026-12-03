"""Settings loaded and validated from the environment.

All configuration lives here instead of scattered module globals, so the rest
of the package can be tested by constructing a ``Settings`` object directly.
Every value is validated at load time: a bad setting must fail at start-up with
a clear message rather than half-working later.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ConfigError

# The project directory: everything default path resolves against this.
BASE_DIR = Path(__file__).resolve().parent.parent


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value in (None, "") else value


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value in (None, ""):
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from exc


def _env_path(name: str, default: Path, base: Path) -> Path:
    """Resolve a configured path relative to the package base directory."""
    raw = os.environ.get(name, "").strip()
    return (base / raw).resolve() if raw else default.resolve()


def _env_ports(name: str, default: str) -> frozenset[int]:
    raw = os.environ.get(name, default).strip()
    ports: set[int] = set()
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if not item.isdigit() or not 1 <= int(item) <= 65535:
            raise ConfigError(f"{name}: {item!r} is not a port between 1 and 65535")
        ports.add(int(item))
    return frozenset(ports)


def _read_secret(path: str, name: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"Could not read {name} ({path}): {exc}") from exc


@dataclass(frozen=True)
class Settings:
    """Validated configuration for one server process.

    Paths and limits are grouped so that a deployment can be reviewed at a
    glance: everything the server dials or writes appears in one place.
    """

    # --- paths ----------------------------------------------------------
    base_dir: Path
    shared_dir: Path
    bot_file: Path
    command_file: Path
    magnet_file: Path
    audit_file: Path | None
    scope_file: Path | None
    db_file: Path

    # --- listener -------------------------------------------------------
    host: str = "127.0.0.1"
    port: int = 8080

    # --- authentication -------------------------------------------------
    token: str = ""
    operator: str = "unknown"

    # --- I2P ------------------------------------------------------------
    i2p_router: str = "http://127.0.0.1:7657"
    i2p_http_proxy: str = "http://127.0.0.1:4444"
    i2p_router_auth: str = ""
    i2p_sync_interval: float = 60.0
    i2p_wait_ready: float = 10.0

    # --- outbound bot calls --------------------------------------------
    http_timeout: float = 5.0
    bot_retries: int = 1
    bot_backoff: float = 0.5
    bot_workers: int = 16
    allowed_ports: frozenset[int] = frozenset({80, 8080})
    allow_private_targets: bool = False
    # Agents may register the address the C2 sees them from; disable behind a
    # reverse proxy that rewrites the socket peer.
    auto_register_remote_addr: bool = True

    # --- limits ---------------------------------------------------------
    cmd_max_len: int = 4096
    body_max_bytes: int = 65536
    command_rate_limit: int = 20
    poll_rate_limit: int = 120
    max_bot_entries: int = 50000
    max_shared_file: int = 2 * 1024 * 1024
    max_line: int = 512

    # --- governance -----------------------------------------------------
    # Refuse to dial or register targets that are not in the engagement
    # scope. This is what stops an unscoped C2 probing out-of-scope hosts.
    scope_required: bool = True
    # The operator/token/session database. Enabled unless explicitly off:
    # with no operators in it, the shared token keeps working unchanged.
    db_enabled: bool = True
    db_required: bool = False
    session_ttl_minutes: int = 60
    # Proof-of-work difficulty for federation posts: leading zero bits.
    forum_difficulty: int = 20
    audit_fsync: bool = False

    # --- transport ------------------------------------------------------
    tls_cert: str = ""
    tls_key: str = ""
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        checks = (
            ("port", self.port, 1, 65535),
            ("bot_workers", self.bot_workers, 1, None),
            ("cmd_max_len", self.cmd_max_len, 1, None),
            ("max_line", self.max_line, 16, None),
            ("body_max_bytes", self.body_max_bytes, 1, None),
            ("command_rate_limit", self.command_rate_limit, 1, None),
            ("poll_rate_limit", self.poll_rate_limit, 1, None),
            ("session_ttl_minutes", self.session_ttl_minutes, 1, None),
        )
        for name, value, low, high in checks:
            if value < low or (high is not None and value > high):
                raise ConfigError(f"{name} out of range: {value}")
        if self.http_timeout <= 0 or self.bot_backoff <= 0:
            raise ConfigError("http_timeout and bot_backoff must be positive")
        if self.i2p_sync_interval <= 0 or self.i2p_wait_ready < 0:
            raise ConfigError(
                "i2p_sync_interval must be positive and i2p_wait_ready >= 0"
            )
        if self.bot_retries < 0:
            raise ConfigError(f"bot_retries must be >= 0, got {self.bot_retries}")
        if self.tls_cert and not self.tls_key:
            raise ConfigError("tls_cert requires tls_key")
        if self.tls_key and not self.tls_cert:
            raise ConfigError("tls_key requires tls_cert")
        if not 0 <= self.forum_difficulty <= 40:
            raise ConfigError(
                f"forum_difficulty must be 0..40, got {self.forum_difficulty}"
            )

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    @property
    def auth_enabled(self) -> bool:
        return bool(self.token)

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> Settings:
        """Build settings from ``os.environ``, validating everything."""
        base = (base_dir or Path(__file__).resolve().parent.parent).resolve()

        token = os.environ.get("C2_TOKEN", "").strip()
        if not token:
            token_file = os.environ.get("C2_TOKEN_FILE", "").strip()
            if token_file:
                token = _read_secret(token_file, "C2_TOKEN_FILE")

        audit_file: Path | None
        audit_raw = os.environ.get("C2_AUDIT_FILE", "").strip()
        if audit_raw:
            audit_file = (base / audit_raw).resolve()
        elif _env_flag("C2_AUDIT_ENABLED", True):
            audit_file = base / "audit.log"
        else:
            audit_file = None

        scope_file: Path | None
        scope_raw = os.environ.get("C2_SCOPE_FILE", "").strip()
        scope_file = (base / scope_raw).resolve() if scope_raw else base / "scope.json"

        db_file: Path
        db_raw = os.environ.get("C2_DB", "").strip()
        db_file = (
            (base / db_raw).resolve() if db_raw else (base / "i2cncit.db").resolve()
        )

        return cls(
            base_dir=base,
            shared_dir=_env_path("C2_SHARED_DIR", base / "shared_bots", base),
            bot_file=_env_path("C2_BOT_FILE", base / "bots.txt", base),
            command_file=_env_path("C2_COMMAND_FILE", base / "commands.json", base),
            magnet_file=_env_path("C2_MAGNET_FILE", base / "magnet_links.txt", base),
            audit_file=audit_file,
            scope_file=scope_file,
            db_file=db_file,
            db_enabled=_env_flag("C2_DB_ENABLED", True),
            db_required=_env_flag("C2_DB_REQUIRED", False),
            session_ttl_minutes=_env_int("C2_SESSION_TTL_MINUTES", 60),
            forum_difficulty=_env_int("C2_FORUM_DIFFICULTY", 20),
            host=_env("C2_HOST", "127.0.0.1"),
            port=_env_int("C2_PORT", 8080),
            token=token,
            operator=_env("C2_OPERATOR", "unknown"),
            i2p_router=_env("C2_I2P_ROUTER", "http://127.0.0.1:7657").rstrip("/"),
            i2p_http_proxy=_env("C2_I2P_HTTP_PROXY", "http://127.0.0.1:4444").rstrip(
                "/"
            ),
            i2p_router_auth=os.environ.get("C2_I2P_ROUTER_AUTH", "").strip(),
            i2p_sync_interval=_env_int("C2_I2P_SYNC_INTERVAL", 60),
            i2p_wait_ready=_env_float("C2_I2P_WAIT_READY", 10.0),
            http_timeout=_env_float("C2_HTTP_TIMEOUT", 5.0),
            bot_retries=_env_int("C2_BOT_RETRIES", 1),
            bot_backoff=_env_float("C2_BOT_BACKOFF", 0.5),
            bot_workers=_env_int("C2_BOT_WORKERS", 16),
            allowed_ports=_env_ports("C2_ALLOWED_PORTS", "80,8080"),
            allow_private_targets=_env_flag("C2_ALLOW_PRIVATE_TARGETS", False),
            auto_register_remote_addr=_env_flag("C2_REGISTER_REMOTE_ADDR", True),
            cmd_max_len=_env_int("C2_CMD_MAX_LEN", 4096),
            body_max_bytes=_env_int("C2_BODY_MAX_BYTES", 65536),
            command_rate_limit=_env_int("C2_RATE_COMMANDS", 20),
            poll_rate_limit=_env_int("C2_RATE_POLLS", 120),
            max_bot_entries=_env_int("C2_MAX_BOTS", 50000),
            max_shared_file=_env_int("C2_MAX_SHARED_FILE", 2 * 1024 * 1024),
            max_line=_env_int("C2_MAX_LINE", 512),
            scope_required=_env_flag("C2_SCOPE_REQUIRED", True),
            audit_fsync=_env_flag("C2_AUDIT_FSYNC", False),
            tls_cert=os.environ.get("C2_TLS_CERT", "").strip(),
            tls_key=os.environ.get("C2_TLS_KEY", "").strip(),
            log_level=_env("C2_LOG_LEVEL", "INFO").upper(),
        )

    def summary(self) -> dict[str, Any]:
        """Safe-to-log view of the settings (never includes the token)."""
        return {
            "host": self.host,
            "port": self.port,
            "auth": "token" if self.auth_enabled else "none",
            "tls": self.tls_enabled,
            "operator": self.operator,
            "scope_required": self.scope_required,
            "scope_file": str(self.scope_file) if self.scope_file else None,
            "audit_file": str(self.audit_file) if self.audit_file else None,
            "i2p_router": self.i2p_router,
            "allowed_ports": sorted(self.allowed_ports),
            "allow_private_targets": self.allow_private_targets,
            "sync_interval": self.i2p_sync_interval,
        }


__all__ = ["Settings"]
