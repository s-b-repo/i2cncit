# i2cncit — C2 server over I2P with bot sharing via magnet torrents

> **Authorized use only.** This is a red-team / research tool. Run it only on
> hosts you own or have written permission to operate on. See
> [SECURITY.md](SECURITY.md) for the threat model, defaults, and how to
> harden a deployment.

---

## What this is

`i2cncit` is a small command-and-control framework with three components:

| File | Role |
| --- | --- |
| `pcnc.py` | The control server. Keeps the bot roster, serves commands, and syncs peer rosters over I2P. |
| `cli.py` | Operator CLI. Talks to `pcnc.py` over HTTP. |
| `examplebotforvictim.py` | Reference agent. Polls for commands, exposes `/ping` and `/run`. |
| `tests/test_pcnc.py` | Test suite for the HTTP surface. |

Every C2 server can also **share its bot roster with other C2 servers** by
publishing a `.txt` file through I2P's `i2psnark` and handing out the magnet
link. Each server merges those peer rosters into its own `bots.txt`, so a bot
discovered by one operator becomes visible to the others. There is no central
authority and no registration.

Versions and changelog are produced by [Release Please](.github/copilot-instructions.md);
commit messages must follow Conventional Commits.

---

## Quick start

```bash
# 1. dependencies
pip3 install flask requests

# 2. start I2P (only needed for roster sharing) and its web console
#    http://127.0.0.1:7657/i2psnark/

# 3. run the server and read the token once
export C2_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python3 pcnc.py            # http://127.0.0.1:8080

# 4. in a second terminal, drive it with the CLI
C2_TOKEN="$C2_TOKEN" python3 cli.py
```

The generated token is the shared secret between the server, the CLI, and every
agent. **There is no default token and no recovery path** — if you lose it,
generate a new one and update the agents.

A full worked example, including roster sharing, lives in
[`docs/EXAMPLES.md`](docs/EXAMPLES.md).

---

## Project layout

```
.
├── pcnc.py                  # control server (HTTP API)
├── cli.py                   # operator CLI
├── examplebotforvictim.py   # reference agent
├── tests/
│   └── test_pcnc.py         # tests for the server API
├── SECURITY.md              # threat model, defaults, hardening
├── docs/
│   └── EXAMPLES.md          # worked example + curl reference
├── bots.txt                 # merged roster (local + peers), managed by the server
├── commands.json            # queued commands, keyed by bot id or "*"
├── magnet_links.txt         # peer magnet links to join shared torrents
├── shared_bots/             # peer rosters downloaded by i2psnark
└── c2_ips.json              # C2 targets used by the CLI (git-ignored)
```

`bots.txt`, `commands.json`, `shared_bots/`, `magnet_links.txt` and
`c2_ips.json` are **generated or operator state**. They are created on first
run; do not hand-edit them while the server is running (the background sync
loop rewrites `bots.txt` and will drop manual edits).

---

## HTTP API

All endpoints except `GET /` require `Authorization: Bearer $C2_TOKEN`
(or the `X-Auth-Token` header). The server also authenticates itself to the
agents with the same token, so a stolen token grants both directions.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/` | no | Liveness probe. Reports whether auth is required. |
| GET | `/bots` | yes | Merged roster: local `bots.txt` + `shared_bots/*.txt`. |
| GET | `/check` | yes | Status: I2P reachable, magnet file, roster size. |
| GET | `/heartbeat` | yes | Concurrent `GET /ping` of every roster entry. |
| GET | `/queue` | yes | Which commands are queued. |
| GET | `/getcmd/<botid>` | yes | Command queued for a bot, plus a change id. |
| POST | `/register` | yes | Agent check-in; records bot id and dialable address. |
| POST | `/sendcmd` | yes | Queue a command for one bot. |
| POST | `/runall` | yes | Queue a command for **every** bot. |
| POST | `/broadcast` | yes | Push a command to all live bots **now**. |
| POST | `/clearcmd` | yes | Drop a queued command (`botid` or `"*"`). |

`/getcmd/<botid>` returns JSON:

```json
{"botid": "host_abc", "cmd": "whoami", "owner": "host_abc", "id": "host_abc:2"}
```

`id` changes every time the command is re-queued, so an agent can distinguish
"no command" from "same command again". An unknown bot id returns
`{"cmd": ""}`, and a command addressed to `*` applies to every bot until it is
overridden per bot or cleared.

The agent's `/run` and `/ping` endpoints require the same bearer token and can
additionally be restricted to specific C2 addresses with `BOT_ALLOWED_C2`.

### `commands.json`

```json
{
  "commands": {
    "host_abc": "whoami",
    "*": "ipconfig /all"
  },
  "seq": {"host_abc": 2, "*": 1}
}
```

The server migrates the legacy flat `{"botid": "cmd"}` file automatically on
first read, and treats a file it cannot parse as empty rather than crashing.

---

## Configuration

Anything with a default is optional; anything marked **required for exposure**
must be set before the server listens on anything other than `127.0.0.1`.

### Server (`pcnc.py`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `C2_HOST` | `127.0.0.1` | Bind address. `0.0.0.0`/`::` without a token is refused. |
| `C2_PORT` | `8080` | Listen port. |
| `C2_TOKEN` | unset | Shared secret. **Required to expose the server.** |
| `C2_TOKEN_FILE` | unset | Read the token from a file instead. |
| `C2_ALLOW_INSECURE` | off | Escape hatch to bind publicly without a token. |
| `C2_TLS_CERT`, `C2_TLS_KEY` | unset | Serve HTTPS. Use in addition to `C2_TOKEN`, never instead. |
| `C2_I2P_ROUTER` | `http://127.0.0.1:7657` | Router console base URL. |
| `C2_SYNC_INTERVAL` | `60` | Seconds between roster sync passes. |
| `C2_ALLOW_PRIVATE_TARGETS` | off | Allow dialling private/loopback/cloud-metadata addresses. |
| `C2_ALLOWED_PORTS` | `80,8080` | Ports the server may dial on a bot. |
| `C2_MAX_BOTS` | `50000` | Roster cap; extra entries are dropped and logged. |
| `C2_CMD_MAX_LEN` | `4096` | Maximum command length. |
| `C2_BODY_MAX_BYTES` | `65536` | Maximum request body size (= 413 above it). |
| `C2_RATE_COMMANDS` | `20` | `/min` per client on command endpoints. |
| `C2_RATE_POLLS` | `120` | `/min` per client on `/getcmd`, `/register`, `/heartbeat`. |
| `C2_BOT_FILE`, `C2_COMMAND_FILE`, `C2_SHARED_DIR`, `C2_MAGNET_FILE` | `bots.txt`, `commands.json`, `shared_bots/`, `magnet_links.txt` | File locations. |
| `C2_LOG_LEVEL` | `INFO` | Logging verbosity. |

### CLI (`cli.py`)

`C2_TOKEN` / `C2_TOKEN_FILE` (same token as the server), `C2_PORT` (default
`8080`). Targets are saved in `c2_ips.json`, which is git-ignored on purpose.

### Agent (`examplebotforvictim.py`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `C2_URL` | *(required)* | Base URL of the control server. |
| `C2_TOKEN` | unset | Shared secret; must match the server. |
| `BOT_LISTEN_HOST` / `BOT_PORT` | `0.0.0.0` / `80` | Where the agent serves `/ping` and `/run`. |
| `BOT_ALLOWED_C2` | unset | Comma-separated C2 addresses allowed to push commands. |
| `BOT_POLL_INTERVAL` | `10` | Seconds between polls (exponential backoff on failure). |
| `BOT_POLL_MAX_BACKOFF` | `120` | Backoff ceiling. |
| `BOT_REDACT_OUTPUT` | off | Keep command output out of the agent's stdout. |
| `BOT_LOG_LEVEL` | `INFO` | Logging verbosity. |

---

## Agent behaviour

The reference agent (`examplebotforvictim.py`) runs on Windows. It:

1. Registers itself with `POST /register` and reports `host:port` for pushes.
2. Polls `GET /getcmd/<botid>` every `BOT_POLL_INTERVAL` seconds, with
   exponential backoff (to `BOT_POLL_MAX_BACKOFF`) when the C2 is unreachable.
3. Runs commands with `cmd.exe /C`, or with `powershell.exe -Command` when the
   command starts with `ps:`. Output goes to the agent's stdout (unless redacted).
4. Accepts immediate pushes on `POST /run`, authenticated and, when
   `BOT_ALLOWED_C2` is set, restricted to the listed C2 addresses.

A command is executed once per change of its `id`, so an identical command
queued twice runs twice, and a polled command never runs twice.

---

## I2P roster sharing

1. Put bot addresses in `shared_bots/local.txt`, one per line; `#` comments are
   ignored.
2. In `i2psnark`, create a torrent for the `shared_bots/` folder and copy the
   magnet link.
3. Distribute the magnet link to other operators, or add theirs to
   `magnet_links.txt`.
4. `pcnc.py` adds those magnets on start-up and merges everything under
   `shared_bots/` into `bots.txt` every `C2_SYNC_INTERVAL` seconds.

Merge rules and limits: files are skipped if hidden, partial (`.part`), larger
than 2 MB, or containing lines longer than 512 bytes. Invalid lines are dropped
and the merge is capped at `C2_MAX_BOTS` entries. `bots.txt` is rewritten only
when the merged roster actually changes.

Note that the server dials bots over **plain HTTP**, so a shared roster can put
loopback, RFC1918 or cloud-metadata addresses in it. That is exactly why
`C2_ALLOW_PRIVATE_TARGETS` and `C2_ALLOWED_PORTS` exist — see
[SECURITY.md](SECURITY.md).

---

## Tests

```bash
python3 -m unittest discover -s tests -v     # 36 tests, no sockets needed
```

The suite covers authentication (missing/wrong/valid token), input validation,
the broadcast-vs-per-bot command model, legacy `commands.json` migration,
roster merging and caps, address parsing and the outbound-target policy, rate
limiter bounding, and bind-mode selection.

---

## Legal / ethical use

This software is provided for authorized security testing, research and
education only. Using it against systems you do not own or lack explicit
permission to operate on is illegal in most jurisdictions. You are solely
responsible for how you use it.