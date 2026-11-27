"""Operator command-line interface for the control server.

Usage::

    cli.py [--target host[:port]] [--json] <command> [args]

The historical interactive menu is gone: a scriptable subcommand interface is
what an operator actually needs mid-engagement, and it makes the audit trail
meaningful because every action names its target explicitly.

Examples::

    python3 cli.py status
    python3 cli.py --target 10.0.0.5 bots
    python3 cli.py send lab-pc_0a1b2c3d4e "ps:Get-Date"
    python3 cli.py runall "whoami"
    python3 cli.py push "hostname"
    python3 cli.py clear lab-pc_0a1b2c3d4e
    python3 cli.py scope
    python3 cli.py audit --limit 50

Errors are reported as ``error: <reason>`` on stderr with exit status 2; the
GUI reads the same API surface through :mod:`i2cncit.api`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .api import (
    DEFAULT_CONFIG,
    DEFAULT_PORT,
    ApiClient,
    ApiError,
    load_targets,
    load_token,
    resolve_target,
    save_targets,
    valid_target,
)

TIMEOUT = 30


# --------------------------------------------------------------------------
# output helpers
# --------------------------------------------------------------------------


def fail(message: str, code: int = 2) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(code)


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
        default=os.environ.get("C2_I2P_HTTP_PROXY", "http://127.0.0.1:4444"),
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

    try:
        target = resolve_target(args.target, config)
    except ApiError as exc:
        fail(str(exc))

    try:
        client = ApiClient(target, token, args.port, args.i2p_proxy, args.timeout)
        as_json = args.json

        if args.command == "status":
            emit(client.get("/check"), as_json, render_status)
        elif args.command == "bots":
            emit(client.get("/bots"), as_json, render_bots)
        elif args.command == "heartbeat":
            emit(client.get("/heartbeat"), as_json, render_heartbeat)
        elif args.command == "queue":
            emit(client.get("/queue"), as_json, render_queue)
        elif args.command == "scope":
            emit(client.get("/scope"), as_json, render_scope)
        elif args.command == "audit":
            emit(client.get(f"/audit?limit={args.limit}"), as_json, render_audit)
        elif args.command == "send":
            emit(
                client.post("/sendcmd", {"botid": args.botid, "cmd": args.cmd}),
                as_json,
                render_simple,
            )
        elif args.command == "runall":
            emit(client.post("/runall", {"cmd": args.cmd}), as_json, render_simple)
        elif args.command == "push":
            emit(client.post("/broadcast", {"cmd": args.cmd}), as_json, render_simple)
        elif args.command == "clear":
            emit(
                client.post("/clearcmd", {"botid": args.botid}), as_json, render_simple
            )
        else:  # pragma: no cover - argparse rejects unknown commands
            parser.print_help()
            return 2
        return 0
    except ApiError as exc:
        fail(str(exc))
    return 0


def handle_targets(args, config: Path) -> int:
    try:
        targets = load_targets(config)
    except ApiError as exc:
        fail(str(exc))

    sub = args.targets_command

    if sub is None or sub == "list":
        current = args.target or (targets[0] if targets else "")
        if not targets:
            print("No saved targets.")
        for entry in targets:
            print(f"{'*' if entry == current else ' '} {entry}")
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


__all__ = ["ApiClient", "ApiError", "build_parser", "main", "run_cli"]


if __name__ == "__main__":
    raise SystemExit(main())
