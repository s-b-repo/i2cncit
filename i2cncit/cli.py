"""Operator command-line interface for the control server.

Usage::

    cli.py [--target host[:port]] [--json] <command> [args]

The historical interactive menu is gone: a scriptable subcommand interface is
what an operator actually needs mid-engagement, and it makes the audit trail
meaningful because every action names its target explicitly.

Examples::

    python3 cli.py bots
    python3 cli.py --target 10.0.0.5 heartbeat
    python3 cli.py send lab-pc_0a1b2c3d4e "ps:Get-Date"
    python3 cli.py runall "whoami"
    python3 cli.py push "hostname"
    python3 cli.py clear lab-pc_0a1b2c3d4e
    python3 cli.py scope --json
    python3 cli.py audit --limit 50
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import requests

from .validation import IDENTIFIER_RE, is_i2p_host, split_host_port

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = BASE_DIR / "c2_ips.json"
DEFAULT_PORT = 8080
DEFAULT_I2P_PROXY = "http://127.0.0.1:4444"
TIMEOUT = 30


# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------


def load_token() -> str:
    token = os.environ.get("C2_TOKEN", "").strip()
    if not token:
        token_file = os.environ.get("C2_TOKEN_FILE", "").strip()
        if token_file:
            try:
                token = Path(token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                fail(f"Could not read C2_TOKEN_FILE: {exc}")
    return token


def load_targets(config: Path) -> list[str]:
    if not config.exists():
        return []
    try:
        data = json.loads(config.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail(f"{config.name} is unreadable ({exc}); delete it and re-add targets.")
    if isinstance(data, dict):
        data = data.get("targets", [])
    if not isinstance(data, list):
        fail(f"{config.name} must contain a list of targets.")
    return [str(item) for item in data if valid_target(str(item))]


def save_targets(config: Path, targets: list[str]) -> None:
    config.write_text(json.dumps(targets, indent=2) + "\n", encoding="utf-8")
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


def resolve_target(args, config: Path) -> str:
    target = args.target or args.env_target
    if target:
        target = target.strip().rstrip("/")
    if not target:
        targets = load_targets(config)
        if not targets:
            fail(
                "No target configured. Pass --target, add one with "
                f"'targets add <host>', or create {config.name}."
            )
        target = targets[0]
    if not valid_target(target):
        fail(f"Invalid target: {target!r}")
    return target


def fail(message: str, code: int = 2) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(code)


# --------------------------------------------------------------------------
# API client
# --------------------------------------------------------------------------


class Client:
    """Thin HTTP client for the C2 API with correct URL handling."""

    def __init__(
        self, target: str, token: str, port: int, i2p_proxy: str, timeout: int
    ):
        self.host = target
        self.token = token
        self.timeout = timeout
        self.port = port
        self.i2p_proxy = i2p_proxy

    @property
    def is_i2p(self) -> bool:
        host, _ = split_host_port(self.host)
        return bool(host) and is_i2p_host(host)

    @property
    def base_url(self) -> str:
        """``http://host[:port]``, using the target's own port when it has one.

        Appending the default port to a target that already carries one is
        what produced URLs like ``http://10.0.0.5:8080:8080``.
        """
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
            response = requests.request(
                method,
                f"{self.base_url}{path}",
                json=payload,
                headers=self.headers(),
                timeout=self.timeout,
                proxies=proxies,
            )
        except requests.RequestException as exc:
            fail(f"Could not reach {self.base_url}{path}: {type(exc).__name__}: {exc}")

        if response.status_code == 401:
            fail(
                "401 unauthorized: set C2_TOKEN to the token the server was started with."
            )
        if response.status_code == 403:
            detail = _error_detail(response) or "refused by the server"
            fail(f"403 forbidden: {detail}")
        if response.status_code == 429:
            retry = response.headers.get("Retry-After", "a while")
            fail(f"429 rate limited by the server; retry in {retry}s.")
        if response.status_code >= 400:
            fail(
                f"HTTP {response.status_code}: {_error_detail(response) or 'unknown error'}"
            )
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
            fail(f"Server returned non-JSON: {response.text[:200]}")
        return {}


def _error_detail(response: requests.Response) -> str | None:
    try:
        data = response.json()
    except ValueError:
        return None
    if isinstance(data, dict):
        return data.get("error") or data.get("reason") or data.get("detail")
    return str(data)


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------


def emit(data: Any, as_json: bool, render) -> None:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        render(data)


def render_status(data: dict) -> None:
    print("C2 status")
    for key, value in data.items():
        print(f"  {key:24} {value}")


def render_bots(data: list) -> None:
    print(f"{len(data)} bots")
    for entry in data:
        print(f"  {entry}")


def render_heartbeat(data: dict) -> None:
    print(f"{data['count']} alive")
    for entry in data.get("alive", []):
        print(f"  {entry}")
    denied = data.get("out_of_scope") or []
    if denied:
        print(f"{len(denied)} out of scope")
        for entry in denied:
            print(f"  {entry}")


def render_queue(data: dict) -> None:
    print(
        f"{data['total']} queued commands "
        f"(broadcast={'yes' if data.get('broadcast') else 'no'})"
    )
    for entry in data.get("pending_bots", []):
        print(f"  {entry}")


def render_scope(data: dict) -> None:
    if not data.get("loaded"):
        print(f"Scope not loaded: {data.get('error')}")
        return
    engagement = data.get("engagement") or {}
    print(
        f"Engagement {engagement.get('id', 'unknown')} "
        f"(client {engagement.get('client', 'unknown')})"
    )
    print(f"  authorized by {engagement.get('authorized_by', 'unknown')}")
    if engagement.get("expired"):
        print("  WARNING: this engagement has expired")
    print(f"  {len(data.get('targets', []))} named targets")
    for entry in data.get("targets", []):
        print(f"    {entry}")
    print(f"  {len(data.get('ranges', []))} ranges")
    for entry in data.get("ranges", []):
        print(f"    {entry}")


def render_audit(data: dict) -> None:
    records = data.get("records", [])
    if not records:
        print("No audit records.")
        return
    for record in records:
        target = record.get("target", "-")
        allowed = record.get("scope_allowed")
        flag = "" if allowed is None else ("ok " if allowed else "DENIED ")
        print(
            f"{record['ts']} {flag}{record['action']:<18} {target:<32} "
            f"{record.get('result', '')}"
        )


def render_simple(data: dict) -> None:
    print(json.dumps(data, indent=2, sort_keys=True))


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="Operator CLI for the i2cncit control server.",
    )
    parser.add_argument(
        "--target", "-t", help="C2 host[:port] (default: first in c2_ips.json)"
    )
    parser.add_argument("--env-target", help=argparse.SUPPRESS)
    parser.add_argument(
        "--port",
        "-p",
        type=int,
        default=int(os.environ.get("C2_PORT", DEFAULT_PORT)),
        help=f"C2 port (default {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--token", help="bearer token (default: $C2_TOKEN / $C2_TOKEN_FILE)"
    )
    parser.add_argument(
        "--i2p-proxy",
        default=os.environ.get("C2_I2P_HTTP_PROXY", DEFAULT_I2P_PROXY),
        help="I2P HTTP proxy used when the target is a .i2p address",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=int(os.environ.get("C2_CLI_TIMEOUT", TIMEOUT)),
        help=f"request timeout in seconds (default {TIMEOUT})",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help="target storage file (default c2_ips.json next to this script)",
    )
    parser.add_argument("--version", action="version", version="i2cncit CLI 0.2.0")

    sub = parser.add_subparsers(dest="command", metavar="command")

    sub.add_parser("status", help="server status")
    sub.add_parser("bots", help="list the merged roster")
    sub.add_parser("heartbeat", help="ping every in-scope bot")
    sub.add_parser("scope", help="show the engagement scope")
    sub.add_parser("queue", help="show queued commands")

    send = sub.add_parser("send", help="queue a command for one bot")
    send.add_argument("botid")
    send.add_argument("cmd")

    runall = sub.add_parser("runall", help="queue a command for every bot")
    runall.add_argument("cmd")

    push = sub.add_parser("push", help="push a command to every live bot now")
    push.add_argument("cmd")

    clear = sub.add_parser("clear", help="drop a queued command")
    clear.add_argument("botid", nargs="?", default="*")

    audit = sub.add_parser("audit", help="read the audit trail")
    audit.add_argument("--limit", type=int, default=20)

    targets = sub.add_parser("targets", help="manage saved C2 targets")
    tsub = targets.add_subparsers(dest="targets_command", metavar="list|add|remove")

    tsub.add_parser("list")
    t_add = tsub.add_parser("add")
    t_add.add_argument("host")
    t_rm = tsub.add_parser("remove")
    t_rm.add_argument("host")

    return parser


def run_cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    token = args.token or load_token()
    if not token:
        print(
            "warning: no C2_TOKEN set; the server will reject these calls.",
            file=sys.stderr,
        )

    config: Path = args.config

    if args.command == "targets":
        return handle_targets(args, config)

    target = resolve_target(args, config)
    client = Client(target, token, args.port, args.i2p_proxy, args.timeout)
    as_json = args.json

    if args.command == "status":
        emit(client.request("GET", "/check"), as_json, render_status)
    elif args.command == "bots":
        emit(client.request("GET", "/bots"), as_json, render_bots)
    elif args.command == "heartbeat":
        emit(client.request("GET", "/heartbeat"), as_json, render_heartbeat)
    elif args.command == "queue":
        emit(client.request("GET", "/queue"), as_json, render_queue)
    elif args.command == "scope":
        emit(client.request("GET", "/scope"), as_json, render_scope)
    elif args.command == "audit":
        data = client.request("GET", f"/audit?limit={args.limit}")
        emit(data, as_json, render_audit)
    elif args.command == "send":
        emit(
            client.request("POST", "/sendcmd", {"botid": args.botid, "cmd": args.cmd}),
            as_json,
            render_simple,
        )
    elif args.command == "runall":
        emit(
            client.request("POST", "/runall", {"cmd": args.cmd}), as_json, render_simple
        )
    elif args.command == "push":
        emit(
            client.request("POST", "/broadcast", {"cmd": args.cmd}),
            as_json,
            render_simple,
        )
    elif args.command == "clear":
        emit(
            client.request("POST", "/clearcmd", {"botid": args.botid}),
            as_json,
            render_simple,
        )
    else:  # pragma: no cover - argparse rejects unknown commands
        parser.print_help()
        return 2
    return 0


def handle_targets(args, config: Path) -> int:
    targets = load_targets(config)
    sub = args.targets_command

    if sub is None or sub == "list":
        if not targets:
            print("No saved targets.")
        for entry in targets:
            marker = (
                "*"
                if entry == (args.target or (targets[0] if targets else ""))
                else " "
            )
            print(f"{marker} {entry}")
        return 0

    host = args.host.strip().rstrip("/")
    if not valid_target(host):
        fail(f"Invalid target: {host!r}")
    if sub == "add":
        if host in targets:
            print(f"Already saved: {host}")
        else:
            targets.append(host)
            save_targets(config, targets)
            print(f"Added {host}")
        return 0
    if sub == "remove":
        if host not in targets:
            print(f"Not saved: {host}")
            return 1
        targets.remove(host)
        save_targets(config, targets)
        print(f"Removed {host}")
        return 0
    fail(f"Unknown targets subcommand: {sub}")
    return 2


def main(argv: list[str] | None = None) -> int:
    try:
        return run_cli(argv)
    except KeyboardInterrupt:
        print()
        return 130


__all__ = ["Client", "build_parser", "main", "run_cli"]


if __name__ == "__main__":
    raise SystemExit(main())
