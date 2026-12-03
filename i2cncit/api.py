"""Shared HTTP client for the control server.

The CLI and the GUI both go through this one class, so there is a single place
where the token is attached and errors are translated. ``fail`` behaviour is
deliberately *not* here: this module raises :class:`ApiError` and lets the
caller decide how to surface it (exit code for the CLI, a dialog for the GUI).

Every call the CLI or GUI can make lands on an authenticated, scope-checked,
audited server endpoint. That is the point: the GUI cannot do anything the
operator could not do from the CLI, and it cannot do anything the scope file
forbids.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import requests

from .validation import IDENTIFIER_RE, is_i2p_host, split_host_port

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = BASE_DIR / "c2_ips.json"
DEFAULT_PORT = 8080
DEFAULT_I2P_PROXY = "http://127.0.0.1:4444"
TIMEOUT = 30


class ApiError(Exception):
    """A call to the C2 failed, for a reason worth showing the operator."""


# --------------------------------------------------------------------------
# token and target resolution
# --------------------------------------------------------------------------


def load_token() -> str:
    """Token from the environment or a token file; never logged or displayed."""
    token = os.environ.get("C2_TOKEN", "").strip()
    if token:
        return token
    token_file = os.environ.get("C2_TOKEN_FILE", "").strip()
    if not token_file:
        return ""
    try:
        return Path(token_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ApiError(f"Could not read C2_TOKEN_FILE: {exc}") from exc


def load_targets(config: Path) -> list[str]:
    if not config.exists():
        return []
    try:
        import json

        data = json.loads(config.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ApiError(
            f"{config.name} is unreadable ({exc}); delete it and re-add targets."
        ) from exc
    if isinstance(data, dict):
        data = data.get("targets", [])
    if not isinstance(data, list):
        raise ApiError(f"{config.name} must contain a list of targets.")
    return [str(item) for item in data if valid_target(str(item))]


def save_targets(config: Path, targets: list[str]) -> None:
    """Write the saved-targets file atomically and 0600 from the start.

    The old write_text + chmod left the file briefly world-readable (any C2
    address an operator saved was exposed for that window) and truncated the
    file on a crash mid-write. Same helper the roster uses.
    """
    import json

    from .storage import atomic_write_text

    config.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(config, json.dumps(targets, indent=2) + "\n")
    config.chmod(0o600)


def valid_target(value: str) -> bool:
    cleaned = value.strip().rstrip("/")
    if is_i2p_host(cleaned):
        host = cleaned.split(":", 1)[0]
        return bool(host.endswith(".i2p")) and len(host) <= 253
    host, port = split_host_port(cleaned)
    if not host or port is None:
        return False
    return bool(IDENTIFIER_RE.match(host)) and 1 <= port <= 65535


def resolve_target(target: str | None, config: Path) -> str:
    """The configured target, or the first saved one."""
    if target and target.strip():
        target = target.strip().rstrip("/")
    else:
        targets = load_targets(config)
        if not targets:
            raise ApiError(
                "No target configured. Pass a target, add one to "
                f"{config.name}, or set C2_PORT."
            )
        target = targets[0]
    if not valid_target(target):
        raise ApiError(f"Invalid target: {target!r}")
    return target


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------


class ApiClient:
    """Thin HTTP client for the C2 API with correct URL handling.

    The previous version prefixed ``http://`` onto a target that already had a
    scheme and appended ``:8080`` onto a target that already had a port, which
    produced URLs like ``http://10.0.0.5:8080:8080``. That is why the port
    handling here is explicit.
    """

    def __init__(
        self,
        target: str,
        token: str = "",
        port: int = DEFAULT_PORT,
        i2p_proxy: str = DEFAULT_I2P_PROXY,
        timeout: int = TIMEOUT,
        session: requests.Session | None = None,
    ) -> None:
        self.host = target
        self.token = token
        self.port = port
        self.i2p_proxy = i2p_proxy
        self.timeout = timeout
        self._session = session or requests.Session()

    @property
    def is_i2p(self) -> bool:
        host, _ = split_host_port(self.host)
        return bool(host) and is_i2p_host(host)

    @property
    def base_url(self) -> str:
        _host, sep, port_text = self.host.rpartition(":")
        if sep and port_text.isdigit():
            return f"http://{self.host}"
        return f"http://{self.host}:{self.port}"

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        proxies = (
            {"http": self.i2p_proxy, "https": self.i2p_proxy} if self.is_i2p else None
        )
        try:
            response = self._session.request(
                method,
                f"{self.base_url}{path}",
                json=payload,
                headers=self.headers(),
                timeout=self.timeout,
                proxies=proxies,
            )
        except requests.RequestException as exc:
            raise ApiError(
                f"Could not reach {self.base_url}{path}: {type(exc).__name__}: {exc}"
            ) from exc
        return self._unwrap(response, path)

    def _unwrap(self, response: requests.Response, path: str) -> Any:
        if response.status_code == 401:
            raise ApiError(
                "401 unauthorized: set C2_TOKEN to the token the server was "
                "started with."
            )
        if response.status_code == 403:
            raise ApiError(
                f"403 forbidden: {self._detail(response) or 'refused by the server'}"
            )
        if response.status_code == 429:
            retry = response.headers.get("Retry-After", "a while")
            raise ApiError(f"429 rate limited by the server; retry in {retry}s.")
        if response.status_code >= 400:
            raise ApiError(
                f"HTTP {response.status_code} on {path}: "
                f"{self._detail(response) or 'unknown error'}"
            )
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise ApiError(
                f"Server returned non-JSON on {path}: {response.text[:200]}"
            ) from exc

    @staticmethod
    def _detail(response: requests.Response) -> str | None:
        try:
            data = response.json()
        except ValueError:
            return None
        if isinstance(data, dict):
            return data.get("error") or data.get("reason") or data.get("detail")
        return str(data)

    # -- convenience -----------------------------------------------------

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def post(self, path: str, payload: dict[str, Any] | None = None) -> Any:
        return self.request("POST", path, payload or {})


__all__ = [
    "ApiClient",
    "ApiError",
    "load_targets",
    "load_token",
    "resolve_target",
    "save_targets",
    "valid_target",
]
