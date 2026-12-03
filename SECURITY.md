# Security

This document describes how to operate `i2cncit` defensively and what it
deliberately does **not** protect against. It assumes an authorized red-team or
pentest engagement: infrastructure you own or have written permission to run on.

## 1. Trust model

| Direction | Who is trusted? |
| --- | --- |
| Operator → server | Who ever holds `C2_TOKEN`. |
| Server → agent | Who ever holds the same `C2_TOKEN`. |
| C2 ↔ C2 (I2P roster sharing) | **Nobody.** Peer files and magnet links are hostile input. |
| Agent → server (registration) | The authenticated token holder, **and only if the address it comes from is in the engagement scope.** |
| Local GUI → server | Same as the CLI: whoever holds the token, and only for what the scope permits. |
| Browser dashboard → server | Whoever holds the token, **or** a session cookie minted from it. |

The GUI is a client, not a server: it listens on nothing, so it adds no network
surface. The dashboard rides the C2's own port and endpoints. That is
deliberate — every action either one takes is checked, audited and
scope-gated by the same code path the CLI uses. A compromise of the operator
workstation gets an attacker exactly what the CLI gives: whatever the roster and
scope allow, logged in the audit trail under the operator's handle.

### Dashboard sessions

A browser cannot set an `Authorization` header, so the dashboard signs in with a
signed cookie. What that buys and costs an attacker:

* The cookie contains a **digest** of the token, not the token. Flask signs
  cookies but does not encrypt them, so storing the raw value would have leaked
  the secret to anything that could read the cookie (proxy log, XSS, disk).
* The cookie is `HttpOnly` and `SameSite=Strict`, so it is not readable from
  JavaScript and is not attached to cross-site requests.
* Writes from a session must carry that session's CSRF token. A
  credential-guessing or cross-site form POST cannot guess it. Bearer-token
  callers are exempt, as a cross-site form cannot set a header.
* Failed logins are throttled per source address.
* The session expires after 1 hour of idle time.

The remaining risk is the classic one: **anyone who copies the cookie has the
session until it expires.** That is a reason to serve the dashboard over TLS —
which is also the reason `SESSION_COOKIE_SECURE` is set when it is — and to run
`C2_SECRET_KEY` from a file rather than the environment.

The token is the root of trust and the engagement scope is the root of
authorization. One defines *who may operate the tool*; the other defines
*which hosts it is allowed to touch*. Neither implies the other.

## 2. Defaults

What the software does with no configuration, so you know what you are changing
before you change it:

| Control | Default | Effect |
| --- | --- | --- |
| Bind address | `127.0.0.1` | A tokenless server refuses to expose control endpoints publicly, unless `C2_ALLOW_INSECURE=1`. |
| Authentication | off | No `C2_TOKEN` ⇒ no auth. Set `C2_TOKEN` (or `C2_TOKEN_FILE`) for any non-local use. |
| Engagement scope | **required** | No usable scope file ⇒ outbound calls are refused (fail closed), not allowed. |
| Audit trail | on | `audit.log`, flushed per record, rotated at ~5 MB. |
| TLS | off | Plain HTTP commands. Set `C2_TLS_CERT`/`C2_TLS_KEY` or use a TLS reverse proxy. |
| Outbound to bots | public IPs, ports 80/8080 | Private, loopback, link-local and cloud-metadata addresses are refused unless `C2_ALLOW_PRIVATE_TARGETS=1`. |
| Body size | 64 KB | Larger bodies get `413`. |
| Rate limits | 20/min commands, 120/min polls per client | `429` with `Retry-After`. |
| Command output | agent stdout | See `BOT_REDACT_OUTPUT`. |

`0.0.0.0` with a token is *allowed*, because the operator has then explicitly
opted into remote exposure.

## 3. Before an engagement

1. **Generate the token out of band**: `python3 -c "import secrets;print(secrets.token_urlsafe(32))"`.
2. **Write the scope file first**, before you add a single bot. Scope is what
   makes the difference between an authorized test and a compromise.
3. **Distribute the token by a channel that is not the C2 channel** — not the
   magnet link, not the agent registry, not the repository.
4. **Run the server where you can firewall it.** `C2_HOST=127.0.0.1` plus an SSH
   tunnel is the safest default; if you must expose it, use TLS or a
   TLS-terminating reverse proxy in front of it.
5. **Keep `c2_ips.json` and `scope.json` out of git** (the repo ignores
   `c2_ips.json`; the scope file contains client and contact data, so treat it
   the same way) and out of anything you share.
6. **Set `BOT_ALLOWED_C2` on agents** when a push channel is planned, so a bot
   only executes pushes from the exact C2 addresses you control.
7. **Skim `shared_bots/` contents** before joining a peer torrent. Anything in
   there is attacker-controlled.

## 4. What peer-controlled data can do to you

A shared roster file can contain:

* **Arbitrary addresses.** Each one is dialled on `/ping` and `/run`. Outbound
  calls are restricted to allowlisted ports and public addresses, so a shared
  roster cannot reach `169.254.169.254`, `127.0.0.1`, or your own RFC1918
  network. That protection is bypassed only by setting
  `C2_ALLOW_PRIVATE_TARGETS=1` — which you need for a purely internal lab, and
  which you should not set on a C2 that joins unknown peers.
* **Very large files or rosters.** Peer files are skipped above
  `C2_MAX_SHARED_FILE`, lines above `C2_MAX_LINE` are dropped, and rosters are
  capped at `C2_MAX_BOTS`.
* **Junk identifiers.** Anything that reaches the roster has to match
  `^[A-Za-z0-9_][A-Za-z0-9_.:\-]{0,254}$`, so no paths, no newlines, no control
  characters.
* **Bots that report out-of-scope addresses.** Registration is scope-checked;
  a bot reporting an address outside the engagement is refused with 403 and
  recorded.

If you join peers you do not control, use a dedicated, network-isolated C2
instance rather than your primary one.

## 5. What the scope does *not* stop

* It does **not** stop you from writing a scope file that is too broad. Review
  it: `cli.py scope` prints the named targets and ranges in force.
* It does **not** stop an authorized host in scope from being used as a pivot
  beyond it. Commands run inside the engagement; lateral movement is not
  re-scoped.
* It does **not** apply to `/runall` by bot id alone: a command queued for `*`
  reaches every bot that polls, including any that registered before the scope
  changed. Clear the queue and re-import scope when an engagement changes.

## 6. Deployment hardening checklist

- [ ] `C2_TOKEN` generated and stored outside the repo; `C2_TOKEN_FILE` used
      with mode `0600`, and rotated after engagements.
- [ ] `scope.json` written, reviewed, and reviewed again before the final run.
- [ ] `C2_OPERATOR` set so the audit trail names you.
- [ ] `C2_HOST` bound to what is actually needed; `0.0.0.0` only behind TLS and
      a firewall.
- [ ] TLS enabled, or the C2 is reachable only via tunnel/reverse proxy.
- [ ] `C2_ALLOWED_PORTS` reduced to what the agents actually use
      (`80,8080` is only the default).
- [ ] `C2_ALLOW_PRIVATE_TARGETS` off unless bots genuinely live on private
      ranges — and never on a box that joins unknown peers.
- [ ] `C2_RATE_COMMANDS` / `C2_RATE_POLLS` sized for the number of agents.
- [ ] `C2_MAX_BOTS` sized for the engagement (bounds memory and file writes).
- [ ] Agents given `BOT_ALLOWED_C2`, `BOT_REDACT_OUTPUT` and `BOT_MAX_CONCURRENT`.
- [ ] `pcnc.py` is **not** the production deployment story. Flask's dev server
      is convenient; prefer a WSGI server (gunicorn/uwsgi) plus TLS for anything
      that lives longer than an exercise.
- [ ] Logs handled as sensitive: they contain bot ids and addresses.
- [ ] `C2_SECRET_KEY` set (from a file, `0600`) if the dashboard is in use, and
      the dashboard served over TLS. Without TLS the session cookie — and the
      token typed into the login form — cross the network in clear text.

## 7. Known limitations / not protected

- **Bearer-token replay.** The token travels in every request. With no TLS it
  is visible on the wire; it is compared in constant time.
- **Second-factor codes are single-use.** Each accepted TOTP code records the
  counter it was issued for, so a code cannot be replayed inside its own
  30-second window. Codes are still usable within the one-step skew allowance,
  because a phone clock can legitimately drift by that much.
- **Session-cookie theft.** Stealing the dashboard cookie grants the session
  until it expires. It is `HttpOnly` and `SameSite=Strict`, holds a digest
  rather than the token, and expires after an hour idle — but it is still a
  bearer credential, which is why TLS matters.
- **Plain-HTTP login.** The login form posts the token as a form field. Over
  plain HTTP that is on the wire like anything else.
- **The findings board trusts only peers you added.** A node serves its boards to
  any authenticated caller, but only *accepts* posts from addresses in its peer
  table, and only for the boards and identities listed against that peer. An
  `.i2p` peer address may not carry a port, because a port would otherwise cause
  a clearnet dial outside the router proxy.
- **`/getcmd` is scope-checked per bot.** The broadcast queue is reachable by any
  polling bot, since it is meant for all of them; a per-bot command for a host
  outside the engagement is refused with 403 and recorded as a denial.
- **No per-agent credentials.** Every agent knows the same secret, so a
  compromised agent can impersonate the C2 to other agents, and one leaked
  token yields the whole fleet.
- **No command output relay.** Output is written to the agent's stdout only.
  There is deliberately no HTTP endpoint that lets another token holder read
  what ran where.
- **Plain HTTP transport** by default. Integrity and confidentiality are TLS's
  job, and TLS is opt-in at the C2, with no protection for agent→C2 or C2→agent
  traffic other than the token.
- **I2P torrent sharing is anonymous routing, not content authentication.**
  Peer rosters are hostile input by definition (see §4).
- **The reference agent uses `cmd.exe` / `powershell.exe`** with no sandboxing:
  commands run with the privileges of whoever started it, and `/run` executes
  whatever the server pushes.
- **The audit trail is append-only, not tamper-proof.** A local root user can
  rewrite it. Use `C2_AUDIT_FSYNC=1` and ship records off-box if the trail is
  evidence.

## 8. Reporting a vulnerability

Open a private report with the maintainer (GitHub private vulnerability
reporting on this repository). Include the affected file, the payload, and the
