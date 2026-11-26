# Security

This document describes how to operate `i2cncit` defensively and what it
deliberately does **not** protect against. It assumes an authorized red-team or
research deployment: infrastructure you own or have written permission to run
on.

## 1. Trust model

| Direction | Who is trusted? |
| --- | --- |
| Operator → server | Who ever holds `C2_TOKEN`. |
| Server → agent | Who ever holds the same `C2_TOKEN`. |
| C2 → C2 (I2P roster sharing) | **Nobody.** Peer files and magnet links are hostile input. |
| Agent → server (registration) | The authenticated token holder. Addresses are validated. |

The single most important property: **the token is the root of trust.** It is
shared, static, and grants command execution on every bot. Protect it
accordingly (see §3).

## 2. Defaults

What the software does with no configuration at all, so you know what you are
changing before you change it:

| Control | Default | Effect |
| --- | --- | --- |
| Bind address | `127.0.0.1` | No token configured ⇒ the server refuses to expose control endpoints publicly, unless `C2_ALLOW_INSECURE=1`. |
| Authentication | off | No `C2_TOKEN` ⇒ no auth. Set `C2_TOKEN` (or `C2_TOKEN_FILE`) for any non-local use. |
| TLS | off | Plain HTTP commands. Set `C2_TLS_CERT`/`C2_TLS_KEY` or front it with a TLS reverse proxy. |
| Outbound to bots | public IPs, ports 80/8080 | Roster entries pointing at private, loopback, link-local, or cloud-metadata addresses are refused unless `C2_ALLOW_PRIVATE_TARGETS=1`. |
| Body size | 64 KB | Larger bodies get `413`. |
| Rate limits | 20/min commands, 120/min polls per client | `429` with `Retry-After`. |
| Logging | INFO | To stdout. |
| Command output | agent stdout | See `BOT_REDACT_OUTPUT`. |

`0.0.0.0` with a token is *allowed*, because the operator has then explicitly
opted into remote exposure.

## 3. Before an engagement

1. **Generate the token out of band**: `python3 -c "import secrets;print(secrets.token_urlsafe(32))"`.
2. **Distribute it by a channel that is not the C2 channel** (not the magnet
   link, not the agent registry, not the repository).
3. **Run the server where you can firewall it.** `C2_HOST=127.0.0.1` plus an
   SSH tunnel is the safest default; if you must expose it, use `C2_TLS_CERT`
   / `C2_TLS_KEY` or a TLS-terminating reverse proxy in front of it.
4. **Keep `c2_ips.json` out of git** (the repo ignores it) and out of any
   artifact you share.
5. **Set `BOT_ALLOWED_C2`** on agents when a push channel is planned, so a bot
   only executes pushes from the exact C2 addresses you control.
6. **Skim `shared_bots/` contents** before joining a peer torrent. Anything in
   there is attacker-controlled; the address policy exists for a reason.

## 4. What peer-controlled data can do to you

A shared roster file can contain:

- **Arbitrary addresses.** Each one is dialled on `/ping` and `/run`. Requests
  are restricted to allowlisted ports (`C2_ALLOWED_PORTS`), and loopback,
  link-local, multicast, and reserved addresses are rejected at dial time —
  which is what stops a shared roster from pulling cloud metadata or probing
  the operator's own network. That protection is bypassed only if you set
  `C2_ALLOW_PRIVATE_TARGETS=1`.
- **Very large files / rosters.** Shared files are skipped above 2 MB, lines
  above 512 bytes are dropped, and rosters are capped at `C2_MAX_BOTS`.
- **Junk identifiers.** Anything that reaches the roster has to match
  `^[A-Za-z0-9_][A-Za-z0-9_.:\-]{0,254}$`, so no paths, no newlines, no
  control characters.

If you join peers you do not control, consider a dedicated, network-isolated
C2 instance rather than your primary one.

## 5. Deployment hardening checklist

- [ ] `C2_TOKEN` generated and stored outside the repo; `C2_TOKEN_FILE` used,
      `0600` and rotated after engagements.
- [ ] `C2_HOST` bound to what is actually needed; `0.0.0.0` only behind TLS and
      a firewall.
- [ ] TLS enabled, or the C2 is reachable only via tunnel/reverse proxy.
- [ ] `C2_ALLOWED_PORTS` reduced to what the agents actually use
      (`80,8080` is only the default).
- [ ] `C2_ALLOW_PRIVATE_TARGETS` left off unless bots genuinely live on private
      ranges.
- [ ] `C2_RATE_COMMANDS` / `C2_RATE_POLLS` tuned for the number of agents.
- [ ] `C2_MAX_BOTS` sized for the engagement (bounds memory and file writes).
- [ ] Agents receive `BOT_ALLOWED_C2` and `BOT_REDACT_OUTPUT` as appropriate.
- [ ] `pcnc.py` is **not** the production deployment story. Flask's dev server
      is convenient; prefer a WSGI server (e.g. gunicorn/uvicorn) plus TLS for
      anything that lives longer than an exercise.
- [ ] Logs handled as sensitive: they contain bot ids and addresses.

## 6. Known limitations / not protected

- **Bearer-token replay.** The token travels in every request. With no TLS, it
  is visible on the wire (which is why `EXAMPLE.md` walks through TLS). It is
  compared in constant time.
- **No per-agent credentials.** Every agent knows the same secret, so a
  compromised agent impersonates the C2 to other agents, and a leaked token
  yields the whole fleet.
- **No command output relay.** Output is written to the agent's stdout only.
  There is deliberately no HTTP endpoint that would let another holder of the
  token read what ran where.
- **Plain HTTP transport** by default. Integrity and confidentiality are TLS's
  job, and TLS is opt-in at the C2, with no protection for agent→C2 or
  C2→agent traffic except the token.
- **I2P torrent sharing is anonymous routing, not content authentication.**
  Peer rosters are hostile input by definition (see §4).
- **The reference agent uses `cmd.exe` / `powershell.exe`** and no sandboxing:
  commands run with the privileges of whoever started it, and `/run` executes
  whatever the server pushes.

## 7. Reporting a vulnerability

Open a private report with the maintainer (GitHub private vulnerability
reporting on this repository). Include the affected file, the payload, and the
version. Please give a reasonable window before public disclosure.