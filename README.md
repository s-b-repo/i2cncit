# i2cncit — C2 server over I2P with bot sharing via magnet torrents

> **Authorized use only.** This is a red-team / pentest tool. Run it only on
> hosts you own or have written permission to operate on. Scope enforcement and
> the audit trail are built in — read [SECURITY.md](SECURITY.md) for the threat
> model and the hardening checklist.

---

## What this is

`i2cncit` is a command-and-control framework with three components:

| Path | Role |
| --- | --- |
| `i2cncit/` | The framework: control server, storage, scope, audit, I2P, CLI |
| `pcnc.py` | Server launcher (`python3 pcnc.py`, or `python3 -m i2cncit`) |
| `cli.py` | Operator CLI launcher (`python3 cli.py <command>`) |
| `gui.py` | Local operator GUI launcher (`python3 gui.py`) |
| `examplebotforvictim.py` | Reference agent |
| `Dockerfile`, `docker-compose.yml`, `.env.example`, `docs/DEPLOY.md` | containerised deployment |
| `tests/` | 361 unit tests |

Every C2 server can **share its bot roster with other C2 servers** by
publishing a `.txt` file through I2P's `i2psnark` and handing out the magnet
link; each server merges those peer rosters into its own `bots.txt`. There is no
central authority and no registration.

Package layout:

```
i2cncit/
├── config.py      settings, loaded and validated from the environment
├── errors.py      exception hierarchy
├── validation.py  input validation + the outbound-URL policy
├── storage.py     atomic writes, cached roster and command stores
├── auth.py        bearer-token authentication
├── ratelimit.py   bounded rolling-window rate limiting
├── scope.py       engagement scope enforcement
├── audit.py       append-only operator audit log
├── botcomms.py    authenticated, retrying bot calls
├── i2p.py         I2P router console integration
├── app.py         Flask application factory and start-up
├── api.py         shared HTTP client used by the CLI and the GUI
├── auth.py        bearer-token, API-token and dashboard-session auth
├── crypto.py      key manager, AES-256-GCM, key rotation
├── db.py          SQLite schema for operators, tokens, sessions
├── operators.py   accounts, argon2id passwords, TOTP, tokens
├── forum.py       federated board: identities, signed posts, PoW
├── forum_store.py board storage and the federation gate
├── forum_federation.py pull-based peer sync over I2P
├── webui.py       browser dashboard (2FA login)
├── cli.py         operator CLI
└── gui.py         local operator GUI
```

---

## Quick start

```bash
# 1. dependencies
pip3 install flask requests

# 2. declare the engagement (see "Engagement scope" below)
cat > scope.json <<'JSON'
{
  "engagement": {"id": "PT-2026-0042", "client": "Acme",
                 "authorized_by": "you@acme", "expires": "2026-12-31"},
  "targets": ["10.0.0.5", "edge.acme.example.com"],
  "ranges": ["10.0.0.0/24"]
}
JSON
chmod 600 scope.json

# 3. run the server and read the token once
export C2_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export C2_ALLOW_PRIVATE_TARGETS=1        # if your bots live on RFC1918 ranges
python3 pcnc.py                          # http://127.0.0.1:8080

# 4. drive it — CLI at a prompt, GUI or dashboard on the workstation
C2_TOKEN="$C2_TOKEN" python3 cli.py --target 10.0.0.5 status
C2_TOKEN="$C2_TOKEN" python3 gui.py --target 10.0.0.5             # operator mode
C2_TOKEN="$C2_TOKEN" python3 gui.py --target 10.0.0.5 --readonly  # view-only
# then, from the same box: http://127.0.0.1:8080/ui/  (sign in with the token)
```

The generated token is the shared secret between the server, the CLI and every
agent. **There is no default token and no recovery path** — if you lose it,
generate a new one and update the agents.

A worked example with curl equivalents lives in
[`docs/EXAMPLES.md`](docs/EXAMPLES.md). To run it as a container — which is
the recommended way to run anything longer than an afternoon — see
[`docs/DEPLOY.md`](docs/DEPLOY.md), and
[`docs/AUDIT.md`](docs/AUDIT.md) for the findings from the last security review.

---

## Engagement scope

This is the feature that distinguishes a pentest framework from an unconstrained
C2: a scope file states which hosts are authorised, and the server refuses to
dial, register or command anything outside it.

```json
{
  "engagement": {
    "id": "PT-2026-0042",
    "client": "Acme",
    "authorized_by": "jane@acme",
    "expires": "2026-12-31",
    "notes": "Internal perimeter test."
  },
  "targets": ["10.0.0.5", "edge.acme.example.com", "gateway.b32.i2p"],
  "ranges": ["10.0.0.0/24", "2001:db8::/32"]
}
```

* `targets` match exactly and may be hostnames or I2P destinations.
* `ranges` are CIDR blocks.
* `engagement.expires` is honoured.

What it enforces:

* A bot that registers **from an address outside the scope is refused with 403**
  and recorded in the audit trail. This is what keeps an unauthorised host off
  the roster.
* `/broadcast` and `/heartbeat` skip out-of-scope entries and report them under
  `out_of_scope`.
* An out-of-scope target of any kind is refused at dial time by
  `build_target_url`, and never reached with a socket.

**The default is fail closed**: with `C2_SCOPE_REQUIRED=1` (the default) and no
usable scope file, outbound calls are refused rather than silently allowed,
because an unscoped C2 is how out-of-scope testing happens by accident. The
scope file is re-read whenever it changes, so an engagement can be updated
without a restart.

---

## Audit trail

Every state-changing or command-dispatching action appends one JSON line to
`audit.log`:

```json
{"ts": "2026-11-27T09:15:22.104Z", "action": "sendcmd", "operator": "unit-test",
 "target": "lab-pc_0a1b2c3d4e", "scope_allowed": true, "result": "queued", "detail": "7 bytes"}
```

Each record names the operator (a stable handle for the token — never the token
itself), the target, and whether scope allowed it. Denied actions are recorded
as `scope_allowed: false`. Read it with `cli.py audit`, or query `/audit`.
`C2_AUDIT_FSYNC=1` fsyncs each record; the log is rotated automatically when it
exceeds ~5 MB.

---

## HTTP API

All endpoints except `GET /` require `Authorization: Bearer $C2_TOKEN`
(or the `X-Auth-Token` header). The server authenticates itself to agents with
the same token.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/` | no | Liveness probe |
| GET | `/check` | yes | Status: I2P, magnets, roster, scope, engagement |
| GET | `/bots` | yes | Merged roster |
| GET | `/scope` | yes | Engagement scope and whether it loaded |
| GET | `/audit` | yes | Audit trail (`?limit=`) |
| GET | `/heartbeat` | yes | Concurrent `/ping` of in-scope bots |
| GET | `/queue` | yes | Which commands are queued |
| GET | `/getcmd/<botid>` | yes | Command for a bot, plus a change id |
| GET | `/forum/boards` | yes | Boards this node hosts; what a peer pulls first |
| GET | `/forum/boards/<board>` | yes | Posts on a board; `?since=<hash>` for incremental sync |
| GET | `/forum/peers` | yes | The peers this node may pull from |
| GET | `/forum/follows` | yes | Identities this node accepts posts from |
| POST | `/forum/sync` | yes | Pull from every auto-sync peer now |
| POST | `/forum/posts` | yes | Author a post as one of this node's identities |
| POST | `/register` | yes | Agent check-in; records bot id and dialable address |
| POST | `/sendcmd` | yes | Queue a command for one bot |
| POST | `/runall` | yes | Queue a command for **every** bot |
| POST | `/broadcast` | yes | Push a command to all live in-scope bots now |
| POST | `/clearcmd` | yes | Drop a queued command (`botid` or `"*"`) |

On `/forum/*`: a node serves its boards to any authenticated caller, but only
*accepts* posts from addresses in its peer table, and then only for the boards
and identities listed against that peer.

`/getcmd/<botid>` returns:

```json
{"botid": "lab-pc_0a1b2c3d4e", "cmd": "whoami", "owner": "lab-pc_0a1b2c3d4e", "id": "lab-pc_0a1b2c3d4e:2"}
```

`id` changes every time the command is re-queued, so an agent can distinguish
"no command" from "the same command again". A command addressed to `*` applies
to every bot until it is overridden per bot or cleared.

Out-of-scope requests return **403** with a `reason`; rate-limited ones return
**429** with `Retry-After`. On `/forum/*`: a peer is only
ever accepted if its address is in the peer table, and then only for the boards
and identities listed against that peer.

### `commands.json`

```json
{
  "commands": {"lab-pc_0a1b2c3d4e": "whoami", "*": "ipconfig /all"},
  "seq": {"lab-pc_0a1b2c3d4e": 2, "*": 1}
}
```

The legacy flat `{"botid": "cmd"}` form is migrated automatically, and a file
that cannot be parsed is treated as empty rather than crashing the server.

---

## CLI

The interactive menu is gone in favour of subcommands, which is what you
actually want mid-engagement — and it makes the audit trail meaningful because
every action names its target.

```bash
python3 cli.py --target 10.0.0.5 status      # server + engagement status
python3 cli.py bots                          # merged roster
python3 cli.py heartbeat                     # ping the in-scope bots
python3 cli.py scope                         # engagement scope
python3 cli.py queue                         # queued commands
python3 cli.py send <botid> "ps:Get-Date"    # queue a command for one bot
python3 cli.py runall "whoami"               # queue for every bot
python3 cli.py push "hostname"               # push to live bots now
python3 cli.py clear <botid>                 # drop a queued command
python3 cli.py audit --limit 50              # audit trail
python3 cli.py targets add 10.0.0.6          # saved targets (c2_ips.json)
python3 cli.py anything --json               # machine-readable output
```

Targets are stored in `c2_ips.json`, which is git-ignored on purpose and written
with mode `0600`. If the target carries a port (`10.0.0.5:8080`) that port is
used; otherwise `C2_PORT` is. An I2P destination is dialled through
`--i2p-proxy` (default `http://127.0.0.1:4444`).

## Local GUI

A Tkinter window for the operator's own screen. It is a **client** of the HTTP
API — it opens no listener of its own — so every action goes through the same
authenticated, scope-checked endpoints as the CLI and is audited the same way.
Nothing the GUI can do is outside what the scope file permits.

```bash
python3 gui.py --target 10.0.0.5             # operator mode
python3 gui.py --target 10.0.0.5 --readonly # view-only for a shared screen
python3 gui.py --refresh 30                  # poll every 30s (default 10)
```

Tabs: **Bots** (roster, live state, scope flag), **Commands** (send / queue for
all / push now / clear), **Board** (read a board, post to it, federate now),
**Queue**, **Scope** (engagement in force), **Audit** (recent records, denials
highlighted).

How it handles the governance rules:

* **Out-of-scope entries are shown and blocked.** A roster entry outside the
  engagement is rendered `blocked` / `out of scope` rather than hidden, so the
  operator can see what the server refused.
* **Scope problems are loud.** An unloaded, empty or expired engagement raises a
  red banner under the header.
* **Fleet actions need confirmation.** `Queue for ALL` and `Push to live NOW`
  open a dialog naming the engagement and the roster size before they run.
* **Read-only mode disables them entirely.** With `--readonly` the command
  controls are inert and explain why; the views still refresh.
* **Every call is off the main thread**, and a dead bot cannot freeze the
  window; results are marshalled back through a queue.

`--target`, `--token`, `--port`, `--config` and `--i2p-proxy` behave exactly as
in the CLI. With no display the GUI exits with a readable message rather than a
traceback, and `cli.py` remains the scripted path.

## Browser dashboard

`http://<C2_HOST>:<C2_PORT>/ui/` serves a dashboard from the **same process and
port** as the API — it is a set of routes on the running server, not a second
listener you have to firewall.

```bash
# already running from c2 above:
C2_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export C2_SECRET_KEY && exec python3 pcnc.py
# then open http://127.0.0.1:8080/ui/ and sign in with C2_TOKEN
```

Sign-in exchanges `C2_TOKEN` for a signed session cookie, because a browser
cannot set request headers on its own. It is the *same* token and the *same*
endpoints: the dashboard calls `/bots`, `/sendcmd`, `/broadcast` and the rest, so
scope enforcement, rate limiting and the audit trail are unchanged, and there is
no second command path to keep in sync.

| Route | Purpose |
| --- | --- |
| `GET /ui/` | the dashboard |
| `GET /ui/login`, `POST /ui/login` | sign in with the token |
| `GET /ui/logout` | end the session |
| `GET /ui/app.css`, `GET /ui/app.js` | its assets |

Session details:

* The cookie holds a **digest** of the token, not the token: Flask signs
  cookies but does not encrypt them, and the token must not be readable from
  one.
* `HttpOnly`, `SameSite=Strict`, and `Secure` when TLS is on.
* Idle expiry after 1 hour (`SESSION_IDLE_TTL` in `auth.py`).
* **Writes from a session require a CSRF token** (`X-CSRF-Token`, embedded in
  the page), since a browser attaches cookies automatically. Bearer-token
  callers — the CLI, the GUI, the agents — are unaffected, because a
  cross-site form cannot set a header.
* Failed logins are throttled per client address.

`C2_SECRET_KEY` is required for anything that matters: it signs the session
cookie. Without it a per-process secret is generated, which is safe but means
sessions die on restart. Use `C2_SECRET_KEY_FILE` to read it from a file.

### Pick one front end

| | `cli.py` | `gui.py` | browser dashboard |
|---|---|---|---|
| Needs a display | no | yes | no (any browser, also remote) |
| Opens a port | no | no | no (rides the C2's own port) |
| Scriptable | yes | no | no |
| Audit trail | yes | yes | yes |

---

## Configuration

Anything with a default is optional.

### Server

| Variable | Default | Meaning |
| --- | --- | --- |
| `C2_HOST` | `127.0.0.1` | Bind address. `0.0.0.0`/`::` without a token is refused. |
| `C2_PORT` | `8080` | Listen port. |
| `C2_TOKEN` | unset | Shared secret. **Required for any remote use.** |
| `C2_TOKEN_FILE` | unset | Read the token from a file instead. |
| `C2_OPERATOR` | `unknown` | Name recorded in the audit trail. |
| `C2_SECRET_KEY` | unset | Signs the dashboard session cookie. Required in practice. |
| `C2_SECRET_KEY_FILE` | unset | Read the secret from a file instead. |
| `C2_ALLOW_INSECURE` | off | Bind publicly without a token (never in prod). |
| `C2_TLS_CERT`, `C2_TLS_KEY` | unset | Serve HTTPS. Use in addition to `C2_TOKEN`. |
| `C2_SCOPE_FILE` | `./scope.json` | Engagement scope file. |
| `C2_SCOPE_REQUIRED` | `1` | Fail closed when no scope is loaded. |
| `C2_AUDIT_FILE` | `./audit.log` | Audit trail destination. |
| `C2_AUDIT_ENABLED` | `1` | Set 0 to disable the trail. |
| `C2_AUDIT_FSYNC` | off | fsync each audit record. |
| `C2_I2P_ROUTER` | `http://127.0.0.1:7657` | Router console base URL. |
| `C2_I2P_HTTP_PROXY` | `http://127.0.0.1:4444` | Proxy used for `.i2p` bots. |
| `C2_I2P_ROUTER_AUTH` | unset | `Basic` credential for a protected console. |
| `C2_I2P_SYNC_INTERVAL` | `60` | Seconds between sync passes. |
| `C2_I2P_WAIT_READY` | `10` | Seconds to wait for a usable router at startup. |
| `C2_ALLOWED_PORTS` | `80,8080` | Ports the server may dial on a bot. |
| `C2_ALLOW_PRIVATE_TARGETS` | off | Allow private/loopback/cloud-metadata addresses. |
| `C2_REGISTER_REMOTE_ADDR` | `1` | Use the socket peer as a bot's address. |
| `C2_HTTP_TIMEOUT` | `5` | Per-request timeout, seconds. |
| `C2_BOT_RETRIES` | `1` | Retries per bot call on 5xx or transport errors. |
| `C2_BOT_BACKOFF` | `0.5` | Base multiplier for retry backoff. |
| `C2_BOT_WORKERS` | `16` | Shared worker pool size. |
| `C2_RATE_COMMANDS` | `20` | `/min` per client on command endpoints. |
| `C2_RATE_POLLS` | `120` | `/min` per client on `/getcmd`, `/register`, `/heartbeat`. |
| `C2_MAX_BOTS` | `50000` | Roster cap. |
| `C2_MAX_SHARED_FILE` | `2097152` | Peer roster file size cap. |
| `C2_MAX_LINE` | `512` | Longest accepted roster line. |
| `C2_CMD_MAX_LEN` | `4096` | Maximum command length. |
| `C2_BODY_MAX_BYTES` | `65536` | Maximum request body (413 above it). |
| `C2_LOG_LEVEL` | `INFO` | Logging verbosity. |
| `C2_DB` | `./i2cncit.db` | Operator / token / session database. |
| `C2_DB_ENABLED` | `1` | `0` disables the database: shared token only. |
| `C2_DB_REQUIRED` | `0` | `1` fails start-up if the database cannot be opened. |
| `C2_MASTER_KEY` | unset | Base64 32-byte master key. **Required to store any secret.** |
| `C2_MASTER_KEY_FILE` | unset | Read the master key from a file instead. |
| `C2_MASTER_PASSPHRASE` | unset | Derive the master key from a passphrase instead. |
| `C2_FORUM_DIFFICULTY` | `20` | Proof-of-work difficulty for federation posts. |

### CLI

`C2_TOKEN` / `C2_TOKEN_FILE`, `C2_PORT` (8080), `C2_I2P_HTTP_PROXY`,
`C2_CLI_TIMEOUT`, `--target`, `--json`, `--config`.

### Agent

| Variable | Default | Meaning |
| --- | --- | --- |
| `C2_URL` | *(required)* | Base URL, clearnet or `.i2p` |
| `C2_TOKEN` | unset | Shared secret; must match the server |
| `C2_I2P_PROXY` | `http://127.0.0.1:4444` | Proxy for an `.i2p` C2 |
| `BOT_LISTEN_HOST` / `BOT_PORT` | `0.0.0.0` / `80` | Where the agent serves `/ping`, `/run` |
| `BOT_ALLOWED_C2` | unset | C2 addresses allowed to push |
| `BOT_POLL_INTERVAL` | `10` | Seconds between polls |
| `BOT_POLL_MAX_BACKOFF` | `120` | Backoff ceiling |
| `BOT_MAX_CONCURRENT` | `4` | Cap on simultaneous commands |
| `BOT_REDACT_OUTPUT` | off | Keep command output out of stdout |
| `BOT_LOG_LEVEL` | `INFO` | Logging verbosity |

---

## Agent behaviour

The reference agent runs on Windows and is a **reference implementation**, not
production software. It:

1. Registers itself with `POST /register`, reporting `host:port` for pushes.
2. Polls `GET /getcmd/<botid>` every `BOT_POLL_INTERVAL` seconds, with
   exponential backoff (capped at `BOT_POLL_MAX_BACKOFF`) when the C2 is down.
3. Runs commands with `cmd.exe /C`, or `powershell.exe -Command` when the
   command starts with `ps:`. Output goes to the agent's stdout, optional
   redacted.
4. Accepts immediate pushes on `POST /run`, authenticated, and restricted to the
   listed C2 addresses when `BOT_ALLOWED_C2` is set.

Execution is claimed atomically: a poll and a push arriving together cannot run
the same command twice, and repeated delivery of the same `id` runs once.

---

## I2P integration

* **Roster sharing.** Put bot addresses in `shared_bots/local.txt`, create a
  torrent for the folder in `i2psnark`, and distribute the magnet link, or add
  peers' links to `magnet_links.txt`. The server adds magnets once per sync
  pass and merges everything under `shared_bots/` into `bots.txt`.
* **Magnet adds now actually work.** The console requires a CSRF `nonce` on
  form POSTs and rejects unauthenticated ones, so the previous
  `POST action=Add Torrent` was silently answered 403 and nothing was ever
  added. `i2cncit.i2p` scrapes the nonce, forwards `Authorization` if you set
  `C2_I2P_ROUTER_AUTH`, retries once on a stale nonce, and inspects the
  response rather than trusting the status code.
* **Readiness.** `/check` reports `i2p_ok` only when the console is up *and*
  the network is no longer integrating; start-up waits up to
  `C2_I2P_WAIT_READY` seconds.
* **`.i2p` bots.** A roster entry ending in `.i2p` (or `.b32.i2p`) is dialled
  through `C2_I2P_HTTP_PROXY` instead of being resolved locally. The old code
  ran `getaddrinfo()` on those names, always refused, and so couldn't reach an
  I2P host at all. They are matched by name in scope, since CIDR cannot apply.

Merge rules: peer files are skipped if hidden, partial (`.part`), larger than
`C2_MAX_SHARED_FILE`, or containing lines longer than `C2_MAX_LINE`; rosters are
capped at `C2_MAX_BOTS`. `bots.txt` is rewritten only when the merged roster
changes, and reads are cached against the files' stat signatures, so a quiet
60-second pass costs a few `stat()` calls instead of re-parsing every file.

---

## Performance notes

Two hot paths got measurably cheaper, and neither changes who gets contacted:

* **Command delivery.** The command store was re-read and re-parsed from disk on
  every `/getcmd` poll and every sync pass. It is now a read-through cache keyed
  on `(mtime_ns, size)`, so a steady-state poll costs one `stat()`.
* **Bot scans.** Every heartbeat and broadcast built a fresh thread pool and
  fresh connections, so 200 hosts meant 200 connection setups per call. There is
  now one shared worker pool and one `requests.Session` per worker, so
  connections to a bot are reused across polls and pushes, and one slow host
  cannot stall the others.

---

## Tests

```bash
python3 -m unittest discover -s tests -v     # 361 tests, no sockets needed
ruff check .                                 # lint
```

The suite covers settings validation, identifier/command/address policy, the
outbound-URL policy including `.i2p` routing, roster and command store caching,
scope enforcement, the audit trail, auth on every endpoint, rate limiting,
retry behaviour, the GUI's view model, the dashboard's login/session/CSRF, the
key manager and both rotation paths, account lockout, 2FA (including single-use
codes) and API token revoke/expiry, and the federated board's signatures,
proof of work and peer gate. See [`docs/AUDIT.md`](docs/AUDIT.md) for what the
last review found and what is still open.

---

## Legal / ethical use

This software is provided for authorized security testing, research and
education only. Using it against systems you do not own or have explicit
permission to operate on is illegal in most jurisdictions. You are solely
responsible for how you use it.