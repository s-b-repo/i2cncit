# Security audit log

Findings from reviewing this codebase, what was done about each, and what
remains open. Written so the next person does not re-find the same things.

Latest review: 2026-11-29 (full-tree bug audit; the three remaining UFONet
workstream items were closed separately -- see `ufonet/docs/AUDIT.md`).

## Summary

| # | Finding | Severity | Status |
| --- | --- | --- | --- |
| A1 | Empty `C2_TOKEN` opened the whole API while operators existed | **Critical** | Fixed |
| A2 | TOTP codes replayable for the whole validity window | High | Fixed |
| A3 | `ingest` accepted posts from a peer that was never added | High | Fixed |
| A4 | `gateway.i2p:8080` treated as a clearnet host, bypassing the proxy | Medium | Fixed |
| A5 | `/getcmd` leaked per-bot commands outside the engagement scope | Medium | Fixed |
| A6 | Federation downloaded an unbounded response body | Medium | Fixed |
| A7 | IPv6 scope target carrying a port never matched, blackholing it | Medium | Fixed |
| A8 | Dashboard unusable with the database disabled (`503` loop) | Low | Fixed |
| A9 | Test temp directories leaked into `/tmp` on every run | Low | Fixed |
| — | CLI has no admin subcommands (`operator`, `token`, `db`, `forum`) | **Open** | Not done |
| — | No CLI/Tk/dashboard parity for forum or admin commands | Open | Not done |
| — | SQLite file itself is not encrypted | Known boundary | Documented |
| A10 | An expired engagement still authorised every target | High | Fixed |
| A11 | A proof-of-work test flaked ~1 run in 16 | Low | Fixed (test) |
| A12 | `C2_TOKEN` alone did not authenticate: no operator store meant every request was admin | **Critical** | Fixed |

## A1 — an account database with no shared token was an open C2

`matches()` treats an empty shared token as "auth is off", and `resolve()`
consulted it first. So an operator who created accounts (as `docs/DEPLOY.md`
instructs) but did not also set `C2_TOKEN` ran an unauthenticated control plane
with a full account database behind it: every endpoint returned 200 to anyone.

The assumption was correct for the flat-token deployment and wrong the moment
operator accounts existed, because the store is itself a credential source.
`shared_token_active()` now encodes the real rule: an empty shared token only
means "auth off" when there is no operator store. With a store present, the
shared token cannot authenticate and only per-operator API tokens and sessions
do.

Regression tests: `NoTokenButAccountsTests`.

## A2 — TOTP codes were replayable

`verify_totp` called `TOTP.verify(..., valid_window=1)` and recorded nothing, so
a code that worked once worked until its 30-second window closed. That makes
every code a bearer credential, which defeats the point of a second factor
against anyone who can see the request.

`totp_last_step` now records the counter a code was accepted at, and acceptance
and the update happen in one transaction so two concurrent submissions of the
same code cannot both succeed. `for_time` is threaded through
`confirm_totp_enrolment`/`authenticate`/`verify_totp` so tests can pin the clock
instead of sleeping for a window boundary.

Regression tests: `test_a_code_is_accepted_exactly_once`,
`test_a_replayed_code_is_refused`.

## A3 — `ingest` trusted its caller

The peer gate lived in `sync_peer`, which iterates `store.peers()`. `ingest`
itself accepted any `peer` dict, so any caller that reached it — now or after a
future refactor — could inject posts from an address nobody added.

`ingest` now resolves the peer through `get_peer` first and refuses anything
unregistered. The gate is a property of the store rather than of one code path.

Regression tests: `test_a_peer_that_was_never_added_cannot_write`.

## A4 — an I2P name with a port was dialled on the clearnet

`add_peer` classified an address as clearnet unless the whole string ended in
`.i2p`. `gateway.i2p:8080` therefore passed as a hostname and would have been
dialled as `http://gateway.i2p:8080` — on the public internet, not through the
router proxy, and answered by whoever owned that name.

Classification is now on the host part after splitting, and an `.i2p` host may
not carry a port at all.

Regression tests: `test_a_peer_address_rejects_everything_that_is_not_a_bare_host`,
`test_an_i2p_peer_cannot_carry_a_port`.

## A5 — `/getcmd` was an out-of-scope read

The endpoint looked up any bot id with no scope check, so an authenticated
caller could learn the queued command for a host outside the engagement. The
broadcast queue stays open to any polling bot, since it is meant to reach them
all; per-bot commands now refuse with 403 and are recorded as
`getcmd_denied`.

## A6 — a peer could force an unbounded download

`forum_federation._get` used `stream=False` and compared
`len(response.content)` against the cap *after* the whole body arrived, so a
peer claiming a large response decided how much memory and bandwidth this node
spent. The read is now streamed and abandoned at the cap, with a
`Content-Length` rejection before any bytes are read.

## A7 — an IPv6 scope target with a port never matched

`decide` stripped brackets before splitting, so `[2001:db8::1]:8080` became an
unparseable string and every IPv6 roster entry carrying a port was silently
treated as out of scope. `split_host_port` runs first, and scope `targets` are
normalised to bare hosts, so an entry and a roster address with a port agree.

Failing closed (refusing) rather than open, so this was a bug, not a hole —
but it would have broken an IPv6 engagement for no visible reason.

## A8 — the dashboard could not run without the database

Sessions live in the database, and the shared-token path called a helper that
aborted 503 when the store was absent. A deployment deliberately running with
the database off therefore had no dashboard at all.

The no-store case now renders with an ephemeral CSRF token. There is nothing to
revoke or protect in that mode, because every request is already permitted.

## A9 — tests leaked directories

Seven test modules allocated temporary directories without cleaning them, which
on a small `/tmp` filled the disk over a few runs. They now use
`TemporaryDirectory` and clean up in `tearDownModule`.

## Open items

**No CLI admin commands.** There is no `operator add`, `token issue`,
`db rotate-master`, `forum post` or `forum sync` on `cli.py`. Everything is
reachable over HTTP and from the dashboard, but the scripted path a
long engagement wants does not exist yet, and `docs/DEPLOY.md` still references
commands that are not implemented. This is the most useful next piece of work.

**No front-end parity.** The Tk GUI and the browser dashboard cover the C2
surface (bots, commands, queue, scope, audit); neither covers the findings board
or operator administration.

**Database file encryption.** No SQLCipher. What is reversible inside the
database is encrypted under a data key that is not in the file, but the file
itself, the roster and the posted bodies are readable with the file. Volume-level
encryption is doing real work in the Docker deployment; see `SECURITY.md`.

## What was checked and found clean

* Signature and proof-of-work checks on every inbound forum post, including
  tamper of any signed field, and insufficient work.
* Constant-time comparison for the shared token and every API token.
* No XSS in the dashboard: every injected value goes through `textContent`
  (bots, audit, queue), never `innerHTML` with user data.
* Lockout after repeated failed logins, per account rather than only per IP.
* Session revocation on logout, and revoking other sessions on password change.
* The scope gate on registration, heartbeat, broadcast and per-bot commands.
* Rate limiting on the command, poll and login paths, all with bounded memory.

## A10 — the engagement's expiry date was displayed but never enforced

`README.md` says "`engagement.expires` is honoured" and the dashboard warns
loudly when it passes, but the warning was the whole of it: `EngagementScope`
computed `expired()` and `decide()` never called it. A scope file with a past
`expires` kept unlocking every target in it, which is exactly how a rushed
engagement runs a week past its authorisation window.

`decide()` now denies with `"engagement <id> expired on <date>"` once the
engagement block is past its date. A scope file with no `engagement` block, or
one whose `expires` is absent/unparseable, is unaffected -- those have no stated
end date, and refusing them would take away the documented behaviour.

Regression tests: `test_expired_engagement_authorises_nothing`,
`test_engagement_still_valid_keeps_working`,
`test_engagement_without_expiry_keeps_working`.

## A11 — a proof-of-work test flaked about one run in sixteen

`test_insufficient_work_is_refused` asserted that a post is refused at
`DIFFICULTY + 4`. `find_nonce()` stops at the first nonce reaching
`DIFFICULTY`, so the post it hands back can overshoot it by chance
(P(>= 4 extra bits) = 2^-4), and when it does the assertion inverts and the
suite fails for a reason that has nothing to do with the code. The test now
asks for strictly more work than the post itself proves
(`difficulty_of(post) + 4`), which cannot flake.


## A12 — the flat-token deployment ran with no authentication at all

`resolve()` opened with `if not _OPERATOR_STORE: return admin`, so the moment
there was no operator store every request was answered as admin. The comment
above it said "With no shared token *and* no operator store", but the condition
never looked at the token, and `shared_token_active()` (the helper that *does*
encode the real rule) was never consulted on that path.

Two ways to land there, both of them the documented set-up:

* `docs/DEPLOY.md`'s flat-token deployment: `C2_TOKEN` set, `cli.py db init`
  never run, `C2_DB_ENABLED` defaulting to true but the file absent.
* The fallback the server takes when the operator database cannot be opened
  (wrong `C2_MASTER_KEY` after a rotation, a corrupt file, `C2_DB_REQUIRED=0`):
  it logs "Operator database unavailable ... continuing with the shared token
  only", which is a sensible availability choice -- and then enforces nothing.
  The start-up line "C2_TOKEN configured: control endpoints require
  authentication" was printed in the same breath, so the log contradicted the
  behaviour.

Found by running `pcnc.py` with a mismatched master key: `GET /scope` answered
200 with no credential, and 200 again with a *wrong* one. The early return is
now gated on "no operator store **and** no shared token"; with nothing
configured at all it stays open, exactly as documented and warned at start-up.

Regression tests: `NoOperatorStoreTests` (wrong token, missing token, correct
token, write endpoints, and nothing-configured-stays-open).
