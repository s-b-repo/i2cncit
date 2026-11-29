"""Local operator GUI for the control server.

Design notes
------------
**No new network surface.** The GUI is a *client* of the existing HTTP API, on
the same authenticated, scope-checked endpoints the CLI uses. It opens no
listener, so there is nothing new to attack, and nothing it can do that the
scope file would refuse — those decisions stay on the server where they belong.

**Read-only by default.** ``--readonly`` disables every command-dispatching
control, leaving status, roster, heartbeat, scope and audit as a pure view.
That is the right mode for a shared screen or a wall display; run without it
only when an operator is at the keyboard.

**The GUI never blocks.** Every network call runs on a worker thread and the
result is marshalled back onto the Tk main loop, so a dead bot cannot freeze
the window.

tkinter is imported at module level because only ``Tk()`` needs a display: the
:class:`Controller` and the view-model functions below stay importable and
testable with no X/Wayland session.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import queue
import sys
import threading
import tkinter as tk
import tkinter.messagebox as messagebox
import tkinter.simpledialog as simpledialog
import tkinter.ttk as ttk
from pathlib import Path
from typing import Any

from .api import (
    DEFAULT_CONFIG,
    DEFAULT_PORT,
    ApiClient,
    ApiError,
    load_token,
    resolve_target,
    valid_target,
)

LOG = logging.getLogger("i2cncit.gui")

REFRESH_INTERVAL_MS = 10_000


class Controller:
    """Every data operation the GUI can perform.

    Kept free of Tk so it can be exercised headlessly: the widgets are a thin
    layer over this. Note that the command methods are not privileged — the
    server re-checks the token and the scope on every one of them.
    """

    def __init__(self, client: ApiClient):
        self.client = client

    # -- reads -----------------------------------------------------------

    def status(self) -> dict[str, Any]:
        return self.client.get("/check")

    def roster(self) -> list[str]:
        return self.client.get("/bots")

    def scope(self) -> dict[str, Any]:
        return self.client.get("/scope")

    def queue(self) -> dict[str, Any]:
        return self.client.get("/queue")

    def heartbeat(self) -> dict[str, Any]:
        return self.client.get("/heartbeat")

    def audit(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.client.get(f"/audit?limit={limit}").get("records", [])

    # -- federated findings board ----------------------------------------

    def forum_boards(self) -> list[str]:
        return self.client.get("/forum/boards").get("boards", [])

    def forum_posts(self, board: str) -> list[dict[str, Any]]:
        return self.client.get(f"/forum/boards/{board}").get("posts", [])

    def forum_peers(self) -> list[dict[str, Any]]:
        return self.client.get("/forum/peers").get("peers", [])

    def forum_follows(self) -> list[str]:
        return self.client.get("/forum/follows").get("follows", [])

    def forum_sync(self) -> dict[str, Any]:
        return self.client.post("/forum/sync", {})

    def forum_post(self, board: str, body: str) -> Any:
        return self.client.post("/forum/posts", {"board": board, "body": body})

    # -- operators ------------------------------------------------------

    def operators(self) -> list[dict[str, Any]]:
        return self.client.get("/operators").get("operators", [])

    def tokens(self) -> list[dict[str, Any]]:
        return self.client.get("/tokens").get("tokens", [])

    # -- writes (server-side scope and audit still apply) ----------------

    def send(self, botid: str, cmd: str) -> Any:
        return self.client.post("/sendcmd", {"botid": botid, "cmd": cmd})

    def runall(self, cmd: str) -> Any:
        return self.client.post("/runall", {"cmd": cmd})

    def push(self, cmd: str) -> Any:
        return self.client.post("/broadcast", {"cmd": cmd})

    def clear(self, target: str) -> Any:
        return self.client.post("/clearcmd", {"botid": target})


# --------------------------------------------------------------------------
# view model (pure functions)
# --------------------------------------------------------------------------


def _scope_targets(scope: dict[str, Any]) -> set[str]:
    return {str(t).lower() for t in scope.get("targets", [])}


def _scope_networks(scope: dict[str, Any]) -> list[Any]:
    """The authorised CIDRs as real network objects, unparseable ones skipped."""
    nets: list[Any] = []
    for item in scope.get("ranges", []):
        try:
            nets.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            continue
    return nets


def _in_scope(host: str, targets: set[str], nets: list[Any]) -> bool:
    """Is one roster host authorised — named target or inside a range?

    Ranges matter as much as targets: a bot at 10.0.0.9 inside 10.0.0.0/24 is
    allowed by the server, and marking it "out of scope" in the GUI (because it
    is not a named target) was a display bug that also blocked acting on it.
    """
    if host in targets:
        return True
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(addr in net for net in nets)


def bot_rows(roster: list[str], scope: dict[str, Any]) -> list[dict[str, Any]]:
    """Roster entries annotated for display.

    ``scope`` supplies the target set and the ranges, so a row can be marked
    out of scope before that host is ever dialled. The GUI shows it and refuses
    to act on it.
    """
    targets = _scope_targets(scope)
    networks = _scope_networks(scope)
    rows: list[dict[str, Any]] = []
    for entry in roster:
        host = entry.split(":", 1)[0].lower()
        rows.append(
            {
                "entry": entry,
                "host": host,
                "allowed": entry.lower() in targets
                or _in_scope(host, targets, networks),
                "is_i2p": host.endswith((".i2p", ".b32.i2p")),
                "alive": None,
                "state": "idle",
            }
        )
    return rows


def heartbeat_state(
    rows: list[dict[str, Any]], heartbeat: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """Merge the latest heartbeat result into the bot rows."""
    alive = set(heartbeat.get("alive", [])) if heartbeat else set()
    for row in rows:
        row["alive"] = row["entry"] in alive if heartbeat is not None else None
        row["state"] = (
            "idle" if row["alive"] is None else ("alive" if row["alive"] else "down")
        )
    return rows


def scope_warnings(scope: dict[str, Any]) -> list[str]:
    """Human-readable problems with the current engagement."""
    warnings: list[str] = []
    if not scope.get("loaded"):
        warnings.append(
            f"Scope is not loaded ({scope.get('error')}); outbound actions are "
            "refused until a valid scope file exists."
        )
        return warnings
    engagement = scope.get("engagement") or {}
    if engagement.get("expired"):
        warnings.append(
            f"Engagement {engagement.get('id')} expired on {engagement.get('expires')}."
        )
    if scope.get("enforced") and not scope.get("targets") and not scope.get("ranges"):
        warnings.append("Scope is enforced but authorises no targets.")
    return warnings


def token_source() -> str:
    """How the token was obtained, without revealing it."""
    if os.environ.get("C2_TOKEN", "").strip():
        return "C2_TOKEN"
    if os.environ.get("C2_TOKEN_FILE", "").strip():
        return "C2_TOKEN_FILE"
    return "none"


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------


def require_display() -> None:
    """Fail with a readable message when there is no display to draw on."""
    if sys.platform.startswith("linux") and not os.environ.get("DISPLAY", "").strip():
        raise SystemExit(
            "error: no DISPLAY set, so the GUI has no window to draw in.\n"
            "Run it on the workstation with a graphical session, or use "
            "cli.py for scripted access."
        )


class Gui:
    """The Tk window: widgets and threads only, no policy."""

    def __init__(
        self,
        controller: Controller,
        *,
        readonly: bool = False,
        refresh_ms: int = REFRESH_INTERVAL_MS,
    ):
        self.controller = controller
        self.readonly = readonly
        self.refresh_ms = refresh_ms
        self._work: queue.Queue[tuple[str, Any, str]] = queue.Queue()
        self._scope: dict[str, Any] = {"targets": [], "ranges": []}
        self._heartbeat: dict[str, Any] | None = None
        self._roster: list[str] = []
        self._rows: list[dict[str, Any]] = []

        self.root = tk.Tk()
        mode = "read-only" if readonly else "operator"
        self.root.title(f"i2cncit [{mode}] — {controller.client.host}")
        self.root.geometry("1080x720")
        self.root.minsize(960, 600)

        self._build()
        self.root.after(self.refresh_ms, self._tick)
        self.root.after(200, self._drain)
        self.refresh_all()

    # -- construction ----------------------------------------------------

    def _build(self) -> None:
        self.root.option_add("*Font", "TkDefaultFont 10")

        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        view_menu = tk.Menu(menubar, tearoff=False)
        view_menu.add_command(
            label="Refresh now", accelerator="F5", command=self.refresh_all
        )
        view_menu.add_command(label="Reconnect...", command=self._reconnect)
        view_menu.add_separator()
        view_menu.add_command(label="Quit", command=self.root.destroy)
        menubar.add_cascade(label="View", menu=view_menu)

        self._build_header()
        self._build_notebook()
        self._build_status()

        self.root.bind("<F5>", lambda _event: self.refresh_all())
        self.root.bind("<Control-q>", lambda _event: self.root.destroy())

    def _build_header(self) -> None:
        header = ttk.Frame(self.root, padding=(10, 8))
        header.pack(fill="x")

        self.scope_banner = tk.Label(
            header, text="", anchor="w", justify="left", fg="#b3261e", wraplength=1000
        )
        self.scope_banner.pack(fill="x", side="top", pady=(0, 6))

        line = ttk.Frame(header)
        line.pack(fill="x")
        self.server_label = ttk.Label(line, text="", font="TkDefaultFont 10 bold")
        self.server_label.pack(side="left")
        ttk.Separator(line, orient="vertical").pack(side="left", fill="y", padx=8)
        self.engagement_label = ttk.Label(line, text="")
        self.engagement_label.pack(side="left")
        ttk.Separator(line, orient="vertical").pack(side="left", fill="y", padx=8)
        self.token_label = ttk.Label(line, text="")
        self.token_label.pack(side="left")

        self.autorefresh_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            line,
            text="auto",
            variable=self.autorefresh_var,
            command=self._toggle_autorefresh,
        ).pack(side="right")
        ttk.Button(line, text="Refresh", command=self.refresh_all).pack(
            side="right", padx=4
        )

    def _build_notebook(self) -> None:
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=(0, 6))

        tabs = {
            "bots": ("Bots", self._fill_bots_tab),
            "commands": ("Commands", self._fill_commands_tab),
            "queue": ("Queue", self._fill_queue_tab),
            "scope": ("Scope", self._fill_scope_tab),
            "forum": ("Board", self._fill_forum_tab),
            "audit": ("Audit", self._fill_audit_tab),
        }
        self.bots_tab = ttk.Frame(notebook, padding=8)
        self.commands_tab = ttk.Frame(notebook, padding=8)
        self.queue_tab = ttk.Frame(notebook, padding=8)
        self.scope_tab = ttk.Frame(notebook, padding=8)
        self.forum_tab = ttk.Frame(notebook, padding=8)
        self.audit_tab = ttk.Frame(notebook, padding=8)

        for key, (label, filler) in tabs.items():
            notebook.add(getattr(self, f"{key}_tab"), text=label)
            filler()

    def _build_status(self) -> None:
        bar = ttk.Frame(self.root, padding=(10, 4))
        bar.pack(fill="x", side="bottom")
        self.status_label = ttk.Label(bar, text="ready", foreground="#555")
        self.status_label.pack(side="left")
        ttk.Button(bar, text="Quit", command=self.root.destroy).pack(side="right")
        self.updated_label = ttk.Label(bar, text="", foreground="#777")
        self.updated_label.pack(side="right", padx=(0, 10))

    # -- bots tab --------------------------------------------------------

    def _fill_bots_tab(self) -> None:
        bar = ttk.Frame(self.bots_tab)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Button(bar, text="Heartbeat", command=self.run_heartbeat).pack(side="left")
        self.send_selected_btn = ttk.Button(
            bar, text="Send to selected...", command=self.send_to_selected
        )
        self.send_selected_btn.pack(side="left", padx=4)
        ttk.Label(bar, text="filter:").pack(side="left", padx=(16, 2))
        self.filter_var = tk.StringVar()
        self.filter_var.trace_add("write", lambda *_args: self._render_bots())
        ttk.Entry(bar, textvariable=self.filter_var, width=24).pack(side="left")
        self.bot_count = ttk.Label(bar, text="")
        self.bot_count.pack(side="right")

        columns = ("entry", "state", "scope")
        self.bot_tree = ttk.Treeview(
            self.bots_tab, columns=columns, show="headings", selectmode="browse"
        )
        self.bot_tree.heading("entry", text="Bot")
        self.bot_tree.heading("state", text="State")
        self.bot_tree.heading("scope", text="Scope")
        self.bot_tree.column("entry", width=460, anchor="w")
        self.bot_tree.column("state", width=100, anchor="center")
        self.bot_tree.column("scope", width=120, anchor="center")

        scrollbar = ttk.Scrollbar(
            self.bots_tab, orient="vertical", command=self.bot_tree.yview
        )
        self.bot_tree.configure(yscrollcommand=scrollbar.set)
        self.bot_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="left", fill="y")

        for state, colour in (("alive", "#1b7f3b"), ("down", "#b3261e")):
            self.bot_tree.tag_configure(state, foreground=colour)
        self.bot_tree.tag_configure("idle", foreground="#777")
        self.bot_tree.tag_configure("blocked", foreground="#b3261e")

    def _fill_commands_tab(self) -> None:
        ttk.Label(
            self.commands_tab,
            text="Queue a command for one bot, or dispatch to every bot. "
            "Commands run with the agent's own privileges.",
            wraplength=900,
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        ttk.Label(self.commands_tab, text="Bot ID").grid(row=1, column=0, sticky="w")
        self.botid_var = tk.StringVar()
        ttk.Entry(self.commands_tab, textvariable=self.botid_var, width=34).grid(
            row=1, column=1, sticky="w", padx=6
        )
        ttk.Button(
            self.commands_tab, text="Use selected", command=self._use_selected
        ).grid(row=1, column=2, sticky="w")

        ttk.Label(self.commands_tab, text="Command").grid(
            row=2, column=0, sticky="w", pady=8
        )
        self.cmd_var = tk.StringVar()
        ttk.Entry(self.commands_tab, textvariable=self.cmd_var, width=60).grid(
            row=2, column=1, sticky="w", padx=6
        )
        ttk.Label(
            self.commands_tab, text="prefix ps: for PowerShell", foreground="#777"
        ).grid(row=3, column=1, sticky="w", padx=6)

        buttons = ttk.Frame(self.commands_tab)
        buttons.grid(row=4, column=1, sticky="w", padx=6, pady=12)
        self.send_btn = ttk.Button(buttons, text="Queue for bot", command=self.send_one)
        self.send_btn.pack(side="left")
        self.runall_btn = ttk.Button(buttons, text="Queue for ALL", command=self.runall)
        self.runall_btn.pack(side="left", padx=6)
        self.push_btn = ttk.Button(buttons, text="Push to live NOW", command=self.push)
        self.push_btn.pack(side="left")

        ttk.Separator(self.commands_tab, orient="horizontal").grid(
            row=5, column=0, columnspan=3, sticky="ew", pady=10
        )
        ttk.Label(self.commands_tab, text="Clear a queued command").grid(
            row=6, column=0, sticky="w"
        )
        ttk.Button(
            self.commands_tab,
            text="Clear broadcast queue",
            command=lambda: self.clear("*"),
        ).grid(row=6, column=1, sticky="w", padx=6, pady=6)
        ttk.Button(
            self.commands_tab, text="Clear selected bot", command=self._clear_selected
        ).grid(row=6, column=1, sticky="e", pady=6)

        self.last_result = ttk.Label(
            self.commands_tab, text="", wraplength=900, foreground="#555"
        )
        self.last_result.grid(row=8, column=0, columnspan=3, sticky="w", pady=10)

    def _fill_queue_tab(self) -> None:
        ttk.Label(self.queue_tab, text="Commands waiting to be collected").pack(
            anchor="w"
        )
        self.queue_tree = ttk.Treeview(
            self.queue_tab,
            columns=("target", "kind"),
            show="headings",
            selectmode="browse",
        )
        self.queue_tree.heading("target", text="Bot / broadcast")
        self.queue_tree.heading("kind", text="Kind")
        self.queue_tree.column("target", width=420, anchor="w")
        self.queue_tree.column("kind", width=140, anchor="center")
        self.queue_tree.pack(fill="both", expand=True, pady=6)

    def _fill_scope_tab(self) -> None:
        self.scope_text = tk.Text(self.scope_tab, wrap="word", height=30)
        self.scope_text.pack(fill="both", expand=True)
        self.scope_text.configure(state="disabled")

    def _fill_forum_tab(self) -> None:
        bar = ttk.Frame(self.forum_tab)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text="board:").pack(side="left")
        self.board_var = tk.StringVar()
        ttk.Entry(bar, textvariable=self.board_var, width=24).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(bar, text="Open", command=self._open_board).pack(side="left")
        ttk.Button(bar, text="Federate now", command=self._federate).pack(
            side="left", padx=8
        )
        self.peer_count = ttk.Label(bar, text="")
        self.peer_count.pack(side="right")

        columns = ("author", "board", "body", "time")
        self.forum_tree = ttk.Treeview(
            self.forum_tab, columns=columns, show="headings", selectmode="browse"
        )
        for column, width in (
            ("author", 200),
            ("board", 140),
            ("body", 460),
            ("time", 170),
        ):
            self.forum_tree.heading(column, text=column)
            self.forum_tree.column(column, width=width, anchor="w")
        scroll = ttk.Scrollbar(
            self.forum_tab, orient="vertical", command=self.forum_tree.yview
        )
        self.forum_tree.configure(yscrollcommand=scroll.set)
        self.forum_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="left", fill="y")

        post_bar = ttk.Frame(self.forum_tab)
        post_bar.pack(fill="x", pady=(8, 0))
        ttk.Label(post_bar, text="post:").pack(side="left")
        self.forum_body = tk.StringVar()
        ttk.Entry(post_bar, textvariable=self.forum_body, width=60).pack(
            side="left", padx=6
        )
        self.forum_post_btn = ttk.Button(
            post_bar, text="Post", command=self._post_forum
        )
        self.forum_post_btn.pack(side="left")

    def _open_board(self) -> None:
        self._board = self.board_var.get().strip()
        if self._board:
            self._submit("forum_posts", self.controller.forum_posts, self._board)

    def _federate(self) -> None:
        if not self._guard():
            return
        self._submit("forum_sync", self.controller.forum_sync)

    def _post_forum(self) -> None:
        if not self._guard():
            return
        board, body = self._board, self.forum_body.get().strip()
        if not board or not body:
            self._error("a board and a body are both required")
            return
        self._submit("forum_post", self.controller.forum_post, board, body)

    def _render_forum_boards(self, boards: list) -> None:
        if boards:
            self._board = boards[0]
            self.board_var.set(boards[0])
        self.peer_count.config(text=f"{len(boards)} board(s)")

    def _render_forum_posts(self, posts: list) -> None:
        self.forum_tree.delete(*self.forum_tree.get_children())
        for record in posts:
            self.forum_tree.insert(
                "",
                "end",
                values=(
                    (record.get("author") or "")[:16] + "…",
                    record.get("board", ""),
                    record.get("body", ""),
                    record.get("created_at", ""),
                ),
            )
        self._set_status(f"{len(posts)} post(s) on {self._board}")

    def _render_forum_peers(self, peers: list) -> None:
        allowed = sum(1 for p in peers if p.get("auto_sync"))
        self.peer_count.config(text=f"{len(peers)} peer(s), {allowed} auto-sync")

    def _fill_audit_tab(self) -> None:
        columns = ("ts", "action", "operator", "target", "allowed", "result")
        self.audit_tree = ttk.Treeview(
            self.audit_tab, columns=columns, show="headings", selectmode="browse"
        )
        for column, width in (
            ("ts", 190),
            ("action", 130),
            ("operator", 130),
            ("target", 220),
            ("allowed", 90),
            ("result", 170),
        ):
            self.audit_tree.heading(column, text=column)
            self.audit_tree.column(column, width=width, anchor="w")
        self.audit_tree.pack(fill="both", expand=True)
        self.audit_tree.tag_configure("denied", foreground="#b3261e")

    # -- threading -------------------------------------------------------

    def _submit(self, label: str, func, *args) -> None:
        """Run ``func`` off the main thread; results come back on the queue."""

        def runner() -> None:
            try:
                self._work.put((label, func(*args), ""))
            except Exception as exc:  # surfaced in the UI, never a traceback
                self._work.put((label, None, f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=runner, daemon=True).start()

    def _drain(self) -> None:
        """Move finished work onto the widgets."""
        while True:
            try:
                label, payload, error = self._work.get_nowait()
            except queue.Empty:
                break
            self._handle(label, payload, error)
        self.root.after(200, self._drain)

    def _handle(self, label: str, payload: Any, error: str) -> None:
        if error:
            self._error(error)
            if label == "refresh":
                self._set_status(f"last refresh failed: {error}")
            return

        if label == "status":
            self._render_header(payload)
        elif label == "roster":
            self._roster = payload
            self._rows = bot_rows(payload, self._scope)
            self._render_bots()
        elif label == "scope":
            self._scope = payload
            self._render_scope(payload)
            # A scope change can un-block or block rows, so re-derive them;
            # the roster and scope responses race on purpose.
            self._rows = bot_rows(self._roster, payload)
            self._render_bots()
        elif label == "heartbeat":
            self._heartbeat = payload
            self._rows = heartbeat_state(self._rows, payload)
            self._render_bots()
            self._set_status(f"heartbeat: {payload.get('count', 0)} alive")
        elif label == "queue":
            self._render_queue(payload)
        elif label == "audit":
            self._render_audit(payload)
        elif label == "forum_boards":
            self._render_forum_boards(payload)
        elif label == "forum_posts":
            self._render_forum_posts(payload)
        elif label == "forum_peers":
            self._render_forum_peers(payload)
        elif label == "forum_follows":
            self._set_status(f"{len(payload)} followed identities")
        elif label == "forum_sync":
            self._ok(
                f"federated {payload.get('accepted', 0)} post(s) from "
                f"{payload.get('peers', 0)} peer(s)"
            )
            self.refresh_forum()
        elif label == "forum_post":
            self._ok(f"posted to {payload.get('board', 'the board')}")
        elif label == "send":
            self._ok(f"queued for {payload.get('botid', 'bot')}")
        elif label == "runall":
            self._ok("broadcast command queued for every bot")
        elif label == "push":
            self._ok(
                f"pushed to {payload.get('sent', 0)}/{payload.get('total', 0)} live bots"
            )
            if payload.get("out_of_scope"):
                self._note(
                    f"skipped out of scope: {', '.join(payload['out_of_scope'])}"
                )
        elif label == "clear":
            self._ok("cleared" if payload.get("cleared") else "nothing was queued")

    # -- rendering -------------------------------------------------------

    def _render_header(self, status: dict) -> None:
        mode = "read-only" if self.readonly else "operator"
        i2p = "OK" if status.get("i2p_ok") else "down"
        self.server_label.config(
            text=f"{self.controller.client.base_url}  [{mode}]  "
            f"i2p:{i2p}  bots:{status.get('bots_total', '?')}"
        )
        engagement = status.get("engagement") or "-"
        expired = " EXPIRED" if status.get("engagement_expired") else ""
        self.engagement_label.config(text=f"engagement: {engagement}{expired}")
        self.token_label.config(text=f"token: {token_source()}")

    def _render_bots(self) -> None:
        self.bot_tree.delete(*self.bot_tree.get_children())
        needle = self.filter_var.get().strip().lower()
        shown = 0
        for row in self._rows:
            entry = row["entry"]
            if needle and needle not in entry.lower():
                continue
            shown += 1
            if row["allowed"]:
                state, scope_text = row["state"], "i2p" if row["is_i2p"] else "in scope"
                tag = row["state"] if row["state"] != "idle" else "idle"
            else:
                state, scope_text, tag = "blocked", "out of scope", "blocked"
            self.bot_tree.insert(
                "", "end", iid=entry, values=(entry, state, scope_text), tags=(tag,)
            )
        self.bot_count.config(text=f"{shown} of {len(self._rows)}")

    def _render_queue(self, data: dict) -> None:
        self.queue_tree.delete(*self.queue_tree.get_children())
        for target in data.get("pending_bots", []):
            kind = "broadcast" if target == "*" else "bot"
            self.queue_tree.insert("", "end", values=(target, kind))

    def _render_scope(self, data: dict) -> None:
        self.scope_text.configure(state="normal")
        self.scope_text.delete("1.0", "end")
        self.scope_text.insert("end", f"Scope file : {data.get('path') or '-'}\n")
        self.scope_text.insert("end", f"Loaded     : {data.get('loaded')}\n")
        self.scope_text.insert("end", f"Enforced   : {data.get('enforced')}\n")
        if data.get("error"):
            self.scope_text.insert("end", f"Error      : {data['error']}\n")
        engagement = data.get("engagement") or {}
        if engagement:
            self.scope_text.insert("end", f"Engagement : {engagement.get('id')}\n")
            self.scope_text.insert("end", f"Client     : {engagement.get('client')}\n")
            self.scope_text.insert(
                "end", f"Authorized : {engagement.get('authorized_by')}\n"
            )
            self.scope_text.insert(
                "end", f"Expires    : {engagement.get('expires') or '-'}\n"
            )
            if engagement.get("expired"):
                self.scope_text.insert("end", "             EXPIRED\n")
        self.scope_text.insert("end", "\nNamed targets:\n")
        for entry in data.get("targets", []):
            self.scope_text.insert("end", f"  {entry}\n")
        self.scope_text.insert("end", "\nRanges:\n")
        for entry in data.get("ranges", []):
            self.scope_text.insert("end", f"  {entry}\n")
        self.scope_text.configure(state="disabled")

        warnings = scope_warnings(data)
        self.scope_banner.config(
            text="\n".join(f"⚠ {warning}" for warning in warnings),
            fg="#b3261e" if warnings else "#555",
        )

    def _render_audit(self, records: list[dict]) -> None:
        self.audit_tree.delete(*self.audit_tree.get_children())
        for record in records:
            denied = record.get("scope_allowed") is False
            self.audit_tree.insert(
                "",
                "end",
                values=(
                    record.get("ts", ""),
                    record.get("action", ""),
                    record.get("operator", ""),
                    record.get("target", ""),
                    "no" if denied else "",
                    record.get("result", ""),
                ),
                tags=("denied" if denied else "",),
            )

    # -- feedback --------------------------------------------------------

    def _set_status(self, text: str) -> None:
        self.status_label.config(text=text)

    def _note(self, text: str) -> None:
        self.status_label.config(text=text)

    def _ok(self, text: str) -> None:
        self.last_result.config(text=f"✓ {text}", foreground="#1b7f3b")

    def _error(self, text: str) -> None:
        self.last_result.config(text=f"✗ {text}", foreground="#b3261e")
        self.status_label.config(text="action failed")
        messagebox.showerror("i2cncit", text, parent=self.root)

    def _confirm(self, title: str, message: str) -> bool:
        return messagebox.askyesno(title, message, parent=self.root)

    def _info(self, title: str, message: str) -> None:
        messagebox.showinfo(title, message, parent=self.root)

    # -- actions ---------------------------------------------------------

    def refresh_all(self) -> None:
        self._set_status("refreshing...")
        for label, func in (
            ("status", self.controller.status),
            ("scope", self.controller.scope),
            ("roster", self.controller.roster),
            ("queue", self.controller.queue),
            ("audit", self.controller.audit),
            ("forum_boards", self.controller.forum_boards),
        ):
            self._submit(label, func)
        self.updated_label.config(text="refreshed just now")

    def refresh_forum(self) -> None:
        """Pull the board again after a post, without the whole refresh."""
        board = getattr(self, "_board", None)
        if board:
            self._submit("forum_posts", self.controller.forum_posts, board)
        self._submit("forum_peers", self.controller.forum_peers)
        self._submit("forum_follows", self.controller.forum_follows)

    def _tick(self) -> None:
        if self.autorefresh_var.get():
            self.refresh_all()
        self.root.after(self.refresh_ms, self._tick)

    def _toggle_autorefresh(self) -> None:
        self._set_status(
            f"auto-refresh {'on' if self.autorefresh_var.get() else 'off'}"
        )

    def _reconnect(self) -> None:
        answer = simpledialog.askstring(
            "Reconnect",
            "C2 target (host[:port]):",
            initialvalue=self.controller.client.host,
            parent=self.root,
        )
        if not answer or not answer.strip():
            return
        target = answer.strip().rstrip("/")
        if not valid_target(target):
            messagebox.showerror(
                "i2cncit", f"Invalid target: {target!r}", parent=self.root
            )
            return
        self.controller.client = ApiClient(
            target,
            self.controller.client.token,
            self.controller.client.port,
            self.controller.client.i2p_proxy,
            self.controller.client.timeout,
        )
        self.root.title(
            f"i2cncit [{'read-only' if self.readonly else 'operator'}] — {target}"
        )
        self.refresh_all()

    def run_heartbeat(self) -> None:
        self._submit("heartbeat", self.controller.heartbeat)

    def _selected_row(self) -> dict | None:
        selection = self.bot_tree.selection()
        if not selection:
            return None
        return next((row for row in self._rows if row["entry"] == selection[0]), None)

    def _use_selected(self) -> None:
        row = self._selected_row()
        if row is None:
            return
        self.botid_var.set(row["entry"])
        if not row["allowed"]:
            self._note(
                f"{row['entry']} is outside the engagement scope; "
                "the server will refuse it."
            )

    def send_to_selected(self) -> None:
        row = self._selected_row()
        if row is None:
            self._info("i2cncit", "Select a bot first.")
            return
        self.botid_var.set(row["entry"])
        self.cmd_var.focus_set()

    def _guard(self) -> bool:
        """Refuse command actions in read-only mode."""
        if self.readonly:
            messagebox.showwarning(
                "i2cncit",
                "This window is read-only.\n\nRestart without --readonly to send "
                "commands.",
                parent=self.root,
            )
            return False
        return True

    def send_one(self) -> None:
        if not self._guard():
            return
        botid, cmd = self.botid_var.get().strip(), self.cmd_var.get().strip()
        if not botid or not cmd:
            self._error("a bot id and a command are both required")
            return
        self._submit("send", self.controller.send, botid, cmd)

    def _confirm_fleet_action(self, title: str, verb: str) -> bool:
        cmd = self.cmd_var.get().strip()
        if not cmd:
            self._error("a command is required")
            return False
        engagement = (self._scope.get("engagement") or {}).get(
            "id", "unknown engagement"
        )
        roster = len(self._rows)
        return self._confirm(
            title,
            f"Engagement {engagement}.\n\n"
            f"{verb} every bot that answers ({roster} on the roster)?\n\n{cmd[:200]}",
        )

    def runall(self) -> None:
        if self._guard() and self._confirm_fleet_action("Queue for every bot", "Queue"):
            self._submit("runall", self.controller.runall, self.cmd_var.get().strip())

    def push(self) -> None:
        if self._guard() and self._confirm_fleet_action(
            "Push to live bots now", "Execute on"
        ):
            self._submit("push", self.controller.push, self.cmd_var.get().strip())

    def clear(self, target: str) -> None:
        if self._guard():
            self._submit("clear", self.controller.clear, target)

    def _clear_selected(self) -> None:
        row = self._selected_row()
        if row is None:
            self._info("i2cncit", "Select a bot first.")
            return
        self.clear(row["entry"])

    # -- lifecycle -------------------------------------------------------

    def run(self) -> None:
        self.root.mainloop()


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gui.py",
        description="Local operator GUI for the i2cncit control server.",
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
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help="target storage file (default c2_ips.json)",
    )
    parser.add_argument(
        "--readonly",
        action="store_true",
        help="view-only mode: no command controls are enabled",
    )
    parser.add_argument(
        "--refresh",
        type=int,
        default=REFRESH_INTERVAL_MS // 1000,
        help="auto-refresh interval in seconds (default 10)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s"
    )
    require_display()

    try:
        token = args.token or load_token()
        target = resolve_target(args.target, args.config)
    except ApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not token:
        print(
            "warning: no C2_TOKEN set; the server will reject these calls.",
            file=sys.stderr,
        )

    client = ApiClient(target, token, args.port, args.i2p_proxy)
    gui = Gui(
        Controller(client),
        readonly=args.readonly,
        refresh_ms=max(1, args.refresh) * 1000,
    )
    gui.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
