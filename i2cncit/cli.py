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

from . import admin
from .admin import AdminError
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
from .config import BASE_DIR, ConfigError, Settings
from .crypto import CryptoError
from .db import DatabaseError
from .operators import OperatorError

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

    add_admin_subcommands(sub, parser)
    return parser


def add_admin_subcommands(sub, parser) -> None:
    """Operator, token and key maintenance, against the database directly.

    These are local, not HTTP: key rotation has to work with the server
    stopped, and creating an operator must not need a running one.
    """
    operator = sub.add_parser(
        "operator", help="manage operator accounts (local database)"
    )
    o = operator.add_subparsers(dest="operator_command", metavar="command")

    o_add = o.add_parser("add", help="create an operator account")
    o_add.add_argument("username")
    o_add.add_argument("--role", choices=("operator", "admin"), default="operator")
    # A secret must never be argv: it is visible in /proc and in shell history.
    # stdin or a 0600 file keeps it out of both, and prompting is the default.
    o_add.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from stdin (for scripted use)",
    )
    o_add.add_argument(
        "--password-file",
        default="",
        help="read the password from a file (mode 0600 recommended)",
    )

    o.add_parser("list", help="list operators")

    for name, helptext in (
        ("disable", "disable an account"),
        ("enable", "re-enable a disabled account"),
        ("delete", "delete an account and its tokens and sessions"),
    ):
        entry = o.add_parser(name, help=helptext)
        entry.add_argument("username")

    o_passwd = o.add_parser("passwd", help="change a password and end sessions")
    o_passwd.add_argument("username")
    o_passwd.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from stdin",
    )
    o_passwd.add_argument(
        "--password-file",
        default="",
        help="read the password from a file",
    )

    o_totp = o.add_parser("totp", help="begin 2FA enrolment")
    o_totp.add_argument("username")
    o_verify = o.add_parser("totp-verify", help="confirm a 2FA enrolment code")
    o_verify.add_argument("username")
    o_verify.add_argument("code")
    o_remove = o.add_parser("totp-disable", help="remove 2FA from an account")
    o_remove.add_argument("username")

    token = sub.add_parser("token", help="manage API tokens (local database)")
    tk = token.add_subparsers(dest="token_command", metavar="command")

    tk_issue = tk.add_parser("issue", help="issue a token; printed once")
    tk_issue.add_argument("username")
    tk_issue.add_argument("name")
    tk_issue.add_argument("--days", type=int, default=0, help="expiry in days")
    tk_issue.add_argument("--role", choices=("operator", "admin"), default="operator")

    tk_list = tk.add_parser("list", help="list tokens")
    tk_list.add_argument("--user", default="")

    tk_revoke = tk.add_parser("revoke", help="revoke a token by id")
    tk_revoke.add_argument("id", type=int)

    database = sub.add_parser("db", help="database and key maintenance (local)")
    d = database.add_subparsers(dest="db_command", metavar="command")

    d.add_parser("status", help="show the database and key state")
    d.add_parser("init", help="create a database and mint a master key")
    d_init = d.add_parser("rotate-master", help="re-wrap the data key")
    d_init.add_argument(
        "--key-stdin",
        action="store_true",
        help="read the new master key from stdin (default: generate one)",
    )
    d_init.add_argument(
        "--key-file",
        default="",
        help="read the new master key from a file (default: generate one)",
    )
    d.add_parser("rotate-dek", help="rotate the data key and re-encrypt")
    d.add_parser("finish-rotation", help="drop the previous data key")
    d.add_parser("rollback-rotation", help="abandon a rotation in progress")
    d.add_parser("purge", help="delete expired sessions and tokens")


def run_cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    token = args.token or load_token()
    if args.command in LOCAL_COMMANDS:
        # These work against the database, so a server token is irrelevant and
        # a warning about it is just noise.
        return run_local(args)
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


LOCAL_COMMANDS = ("operator", "token", "db")


def run_local(args) -> int:
    """Dispatch a local admin command against the database file."""

    try:
        # The database path comes from C2_DB / the default, exactly as it does
        # for the server, so `docker exec` and the container share one file.
        settings = Settings.from_env(base_dir=BASE_DIR)
    except ConfigError as exc:
        return fail(str(exc))
    stores = None
    try:
        # `db init` must see a database that does not exist yet, so it runs
        # before anything opens one.
        if args.command == "db" and args.db_command == "init":
            return admin.cmd_db_init(settings)
        stores = admin.open_stores(settings)
        return dispatch_local(args, stores, settings)
    except (AdminError, OperatorError, CryptoError, DatabaseError) as exc:
        return fail(str(exc))
    finally:
        if stores is not None:
            stores.close()


def dispatch_local(args, stores, settings) -> int:
    command = args.command
    if command == "operator":
        return dispatch_operator(args, stores)
    if command == "token":
        return dispatch_token(args, stores)
    return dispatch_db(args, stores, settings)


def dispatch_operator(args, stores) -> int:
    sub = args.operator_command
    if sub == "add":
        return admin.cmd_operator_add(
            stores,
            args.username,
            password=admin.resolve_password(args),
            role=args.role,
        )
    if sub == "list":
        return admin.cmd_operator_list(stores)
    if sub == "disable":
        return admin.cmd_operator_disable(stores, args.username, enable=False)
    if sub == "enable":
        return admin.cmd_operator_disable(stores, args.username, enable=True)
    if sub == "delete":
        return admin.cmd_operator_delete(stores, args.username)
    if sub == "passwd":
        return admin.cmd_operator_passwd(
            stores, args.username, password=admin.resolve_password(args)
        )
    if sub == "totp":
        return admin.cmd_operator_totp(stores, args.username)
    if sub == "totp-verify":
        return admin.cmd_operator_totp_verify(stores, args.username, args.code)
    if sub == "totp-disable":
        return admin.cmd_operator_totp_disable(stores, args.username)
    if sub is None:
        print(
            "operator: add, list, disable, enable, delete, passwd, "
            "totp, totp-verify, totp-disable",
            file=sys.stderr,
        )
        return 2
    raise AdminError(f"unknown operator command {sub!r}")


def dispatch_token(args, stores) -> int:
    sub = args.token_command
    if sub == "issue":
        return admin.cmd_token_issue(
            stores, args.username, args.name, days=args.days, role=args.role
        )
    if sub == "list":
        return admin.cmd_token_list(stores, args.user)
    if sub == "revoke":
        return admin.cmd_token_revoke(stores, args.id)
    if sub is None:
        print("token: issue, list, revoke", file=sys.stderr)
        return 2
    raise AdminError(f"unknown token command {sub!r}")


def dispatch_db(args, stores, settings) -> int:
    sub = args.db_command
    if sub == "status":
        return admin.cmd_db_status(stores)
    if sub == "init":
        # cmd_db_init(settings): one argument. (The early interception at the
        # top of main() means this branch is normally unreachable, but the
        # signature it called was wrong, so any refactor that routed here
        # raised TypeError instead of initialising.)
        return admin.cmd_db_init(settings)
    if sub == "rotate-master":
        return admin.cmd_db_rotate_master(stores, admin.resolve_key(args))
    if sub == "rotate-dek":
        return admin.cmd_db_rotate_dek(stores)
    if sub == "finish-rotation":
        return admin.cmd_db_finish_rotation(stores)
    if sub == "rollback-rotation":
        return admin.cmd_db_rollback_rotation(stores)
    if sub == "purge":
        return admin.cmd_db_purge(stores)
    if sub is None:
        print(
            "db: status, init, rotate-master, rotate-dek, finish-rotation, "
            "rollback-rotation, purge",
            file=sys.stderr,
        )
        return 2
    raise AdminError(f"unknown db command {sub!r}")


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
