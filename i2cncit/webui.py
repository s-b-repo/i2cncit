"""Browser dashboard for the control server.

The dashboard is served from the existing process on the existing port — it is a
*view* over the same authenticated, scope-checked API, not a second server. The
pages call the JSON API that the CLI and the GUI already use, so:

* scope enforcement, rate limiting and the audit trail are unchanged;
* there is no duplicated command path to keep in sync;
* the UI adds no port to firewall and no listener to attack.

Authentication is a session cookie, because a browser cannot set request
headers on its own. The session stores a *digest* of the token (Flask signs
cookies but does not encrypt them) and every state-changing call from a session
must carry that session's CSRF token. Bearer-token callers keep working
unchanged and are exempt from the CSRF requirement, since a cross-site form
cannot set a header.
"""

from __future__ import annotations

import logging
import secrets

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    redirect,
    request,
    url_for,
)

from . import auth as auth_mod
from .ratelimit import RateLimiter

LOG = logging.getLogger("i2cncit.webui")

bp = Blueprint(
    "webui",
    __name__,
    static_folder=None,
    url_prefix="/ui",
)

# Failed logins are throttled per client address: a shared token means the
# dashboard cannot distinguish a wrong guess from a right one, but it can slow
# the guessing down.
LOGIN_LIMIT = RateLimiter(limit=5, window=60.0, max_keys=1024)

LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>i2cncit — sign in</title>
<link rel="stylesheet" href="{css}">
</head>
<body class="login">
<main class="login-card">
  <h1>i2cncit</h1>
  <p class="muted">Local control dashboard</p>
  {error}
  <form method="post" action="{action}" autocomplete="off">
    <label for="token">Access token</label>
    <input id="token" name="token" type="password" autofocus required
           autocomplete="current-password" spellcheck="false">
    <button type="submit">Sign in</button>
  </form>
</main>
</body>
</html>
"""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="{csrf}">
<title>i2cncit — {title}</title>
<link rel="stylesheet" href="{css}">
</head>
<body>
<header>
  <div class="brand">i2cncit <span class="muted">dashboard</span></div>
  <div class="meta">
    <span id="server"></span>
    <span id="engagement"></span>
    <span id="magnet-line" class="muted"></span>
    <span id="token-source" class="muted"></span>
    <a href="{logout}">Sign out</a>
  </div>
</header>

<div id="banner" class="banner" hidden></div>

<nav class="tabs">
  <button data-tab="bots" class="active">Bots</button>
  <button data-tab="commands">Commands</button>
  <button data-tab="queue">Queue</button>
  <button data-tab="scope">Scope</button>
  <button data-tab="audit">Audit</button>
  <button data-tab="i2p">I2P + Forum</button>
  <label class="auto"><input type="checkbox" id="autorefresh" checked> auto
    <span id="countdown" class="muted"></span></label>
</nav>

<main>
  <section id="tab-bots" class="tab active">
    <div class="toolbar">
      <button class="primary" id="heartbeat">Heartbeat</button>
      <input type="search" id="filter" placeholder="filter bots…">
      <span id="bot-count" class="muted"></span>
    </div>
    <table>
      <thead><tr><th>Bot</th><th>State</th><th>Scope</th><th></th></tr></thead>
      <tbody id="bot-body"></tbody>
    </table>
  </section>

  <section id="tab-commands" class="tab">
    <div class="form">
      <label for="botid">Bot ID</label>
      <input type="text" id="botid" spellcheck="false" autocomplete="off">
      <button id="use-selected">Use selected</button>
      <label for="cmd">Command</label>
      <input type="text" id="cmd" spellcheck="false" autocomplete="off">
      <span class="muted">prefix <code>ps:</code> for PowerShell</span>
      <div class="actions">
        <button class="primary" id="send">Queue for bot</button>
        <button id="runall">Queue for ALL</button>
        <button id="push">Push to live now</button>
        <button id="clear-broadcast">Clear broadcast queue</button>
      </div>
      <p id="result" class="result"></p>
      <p class="muted">Commands run with the agent's own privileges, on hosts the
      engagement covers. Out-of-scope actions are refused by the server and
      recorded in the audit trail.</p>
    </div>
  </section>

  <section id="tab-queue" class="tab">
    <table>
      <thead><tr><th>Target</th><th>Kind</th></tr></thead>
      <tbody id="queue-body"></tbody>
    </table>
  </section>

  <section id="tab-scope" class="tab"><pre id="scope-body"></pre></section>
  <section id="tab-audit" class="tab">
    <table>
      <thead><tr><th>Time</th><th>Action</th><th>Operator</th><th>Target</th>
        <th>Scope</th><th>Result</th></tr></thead>
      <tbody id="audit-body"></tbody>
    </table>
  </section>

  <section id="tab-i2p" class="tab">
    <div class="toolbar">
      <button class="primary" id="forum-sync">Sync now</button>
      <span class="muted">pulls boards from peers you added; verify happens before any write</span>
    </div>
    <pre id="i2p-body" class="i2p-status"></pre>
    <div class="form">
      <label for="forum-board">Board</label>
      <input type="text" id="forum-board" spellcheck="false" autocomplete="off"
             placeholder="findings">
      <label for="forum-body">Post</label>
      <textarea id="forum-body" rows="3" maxlength="4096"
                placeholder="One finding, one board…"></textarea>
      <div class="actions"><button id="forum-post">Publish</button></div>
    </div>
  </section>
</main>

<footer><span id="status" class="muted"></span></footer>
<script src="{js}"></script>
</body>
</html>
"""

APP_CSS = """:root {
  --bg: #101418; --panel: #171d22; --line: #232b32; --text: #e6edf3;
  --muted: #8b98a5; --accent: #2f81f7; --ok: #3fb950; --bad: #f85149;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
.muted { color: var(--muted); }
a { color: var(--accent); }

header {
  display: flex; justify-content: space-between; align-items: baseline;
  gap: 16px; padding: 12px 20px; border-bottom: 1px solid var(--line);
  background: var(--panel);
}
.brand { font-weight: 650; font-size: 15px; }
.meta { display: flex; gap: 16px; align-items: baseline; font-size: 13px; }

.banner {
  padding: 10px 20px; background: rgba(248, 81, 73, 0.12);
  border-bottom: 1px solid var(--bad); color: var(--bad);
}

.tabs { display: flex; gap: 4px; padding: 10px 20px 0; align-items: center; }
.tabs button {
  background: none; border: none; color: var(--muted); padding: 8px 14px;
  cursor: pointer; font: inherit; border-bottom: 2px solid transparent;
}
.tabs button.active { color: var(--text); border-bottom-color: var(--accent); }
.tabs .auto { margin-left: auto; font-size: 13px; color: var(--muted); }
.tabs .auto input { vertical-align: middle; }
.tabs #countdown { margin-left: 4px; }

main { padding: 16px 20px 40px; }
.tab { display: none; }
.tab.active { display: block; }

.toolbar { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; }
#filter { flex: 0 0 220px; }

table { width: 100%; border-collapse: collapse; }
th, td {
  text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line);
}
th { color: var(--muted); font-weight: 500; font-size: 12px;
     text-transform: uppercase; letter-spacing: .04em; }
tbody tr:hover { background: rgba(255,255,255,0.02); }

button, input, input[type="search"] {
  font: inherit; color: var(--text); background: var(--panel);
  border: 1px solid var(--line); border-radius: 6px; padding: 7px 12px;
}
button { cursor: pointer; }
button:hover { border-color: #3a444d; }
button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }

.form { max-width: 720px; display: grid; gap: 8px; }
.form input { width: 100%; }
.form .actions { display: flex; gap: 8px; margin-top: 6px; flex-wrap: wrap; }
.result { margin: 10px 0 0; min-height: 1.5em; }
.result.ok { color: var(--ok); }
.result.err { color: var(--bad); }

pre { background: var(--panel); border: 1px solid var(--line);
      border-radius: 6px; padding: 14px; overflow: auto; }

.state-alive { color: var(--ok); }
.state-down, .state-blocked { color: var(--bad); }
.state-idle { color: var(--muted); }
.row-denied td { color: var(--bad); }

footer { padding: 10px 20px; border-top: 1px solid var(--line); }

.i2p-status {
  background: var(--panel); border: 1px solid var(--line);
  border-radius: 8px; padding: 12px 14px; white-space: pre-wrap;
  font: 12px/1.6 ui-monospace, SFMono-Regular, Menlo, monospace;
}
.form textarea {
  width: 100%; background: var(--bg); color: var(--text);
  border: 1px solid var(--line); border-radius: 6px; padding: 6px 8px;
  font: inherit; resize: vertical;
}

.login body, body.login {
  display: grid; place-items: center; min-height: 100vh;
}
.login-card {
  width: 320px; background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 28px;
}
.login-card h1 { margin: 0 0 2px; font-size: 20px; }
.login-card form { display: grid; gap: 10px; margin-top: 18px; }
.login-card input { width: 100%; }
.login-card .error {
  color: var(--bad); background: rgba(248,81,73,.1);
  border: 1px solid var(--bad); border-radius: 6px; padding: 8px 10px;
  font-size: 13px;
}
"""

APP_JS = """'use strict';
const $ = (id) => document.getElementById(id);
const csrf = () => document.querySelector('meta[name="csrf-token"]').content;

let selected = null;
let roster = [];
let scope = {targets: [], ranges: []};
let lastBeat = null;
let ticker = null;

function status(text) { $('status').textContent = text; }
function result(text, ok) {
  const el = $('result');
  el.textContent = (ok ? '✓ ' : '✗ ') + text;
  el.className = 'result ' + (ok ? 'ok' : 'err');
  status(text);
}

async function api(method, path, body) {
  const headers = {Accept: 'application/json'};
  if (method !== 'GET') headers['X-CSRF-Token'] = csrf();
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, {
    method, headers, credentials: 'same-origin',
    body: body ? JSON.stringify(body) : undefined,
  });
  if (response.status === 401) { location.href = '/ui/login'; return null; }
  if (!response.ok) {
    let detail = response.statusText;
    try { const data = await response.json();
          detail = data.reason || data.error || detail; } catch (_) {}
    throw new Error(detail);
  }
  return response.json();
}

function show(tab) {
  document.querySelectorAll('.tab').forEach((el) => el.classList.remove('active'));
  document.querySelectorAll('.tabs button').forEach(
    (el) => el.classList.toggle('active', el.dataset.tab === tab));
  $('tab-' + tab).classList.add('active');
}
document.querySelectorAll('.tabs button').forEach(
  (b) => b.addEventListener('click', () => show(b.dataset.tab)));

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    if (!/^\\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    n = (n * 256) + value;
  }
  return n >>> 0;
}

function inCidr(host, cidr) {
  const [net, bitsRaw] = cidr.split('/');
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const a = ipv4ToInt(host), b = ipv4ToInt(net);
  if (a === null || b === null) return false;
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : ((-1 << (32 - bits)) >>> 0);
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

function inScope(entry) {
  // Ranges count too: a bot inside an authorised CIDR is in scope even though
  // it is not a named target. Matching only targets marked every range-covered
  // bot "out of scope" in the UI while the server allowed it.
  const targets = (scope.targets || []).map((t) => t.toLowerCase());
  const ranges = (scope.ranges || []).map((r) => r.toLowerCase());
  const host = entry.split(':')[0].replace(/^\[|\]$/g, '').toLowerCase();
  if (targets.includes(entry.toLowerCase()) || targets.includes(host)) return true;
  if (ipv4ToInt(host) !== null) return ranges.some((r) => inCidr(host, r));
  return false;  // IPv6: the server's verdict stands; not matched here
}

function renderRoster() {
  $('bot-body').innerHTML = '';
  const needle = $('filter').value.trim().toLowerCase();
  let shown = 0;
  for (const row of roster) {
    if (needle && !row.entry.toLowerCase().includes(needle)) continue;
    shown++;
    const tr = document.createElement('tr');
    if (row.entry === selected) tr.dataset.selected = 'selected';
    const state = row.allowed
      ? (lastBeat ? (row.alive ? 'alive' : 'down') : 'idle')
      : 'blocked';
    const scopeText = row.allowed ? (row.i2p ? 'i2p' : 'in scope') : 'out of scope';
    tr.innerHTML =
      '<td class="mono"></td>' +
      '<td class="state-' + state + '">' + state + '</td>' +
      '<td>' + scopeText + '</td>' +
      '<td><button class="pick">select</button></td>';
    tr.querySelector('td').textContent = row.entry;
    tr.querySelector('.pick').addEventListener('click', () => {
      selected = row.entry;
      $('botid').value = row.entry;
      renderRoster();
    });
    $('bot-body').appendChild(tr);
  }
  $('bot-count').textContent = shown + ' of ' + roster.length;
}

function renderQueue(data) {
  $('queue-body').innerHTML = '';
  for (const target of data.pending_bots || []) {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td class="mono"></td><td></td>';
    tr.children[0].textContent = target;
    tr.children[1].textContent = target === '*' ? 'broadcast' : 'bot';
    $('queue-body').appendChild(tr);
  }
}

function renderScope(data) {
  $('scope-body').textContent = JSON.stringify(data, null, 2);
  const warnings = [];
  if (!data.loaded) {
    warnings.push('Scope is not loaded (' + data.error + '); outbound actions are refused.');
  } else {
    if (data.engagement && data.engagement.expired) {
      warnings.push('Engagement ' + data.engagement.id + ' expired on ' + data.engagement.expires + '.');
    }
    if (data.enforced && !(data.targets || []).length && !(data.ranges || []).length) {
      warnings.push('Scope is enforced but authorises no targets.');
    }
  }
  const banner = $('banner');
  banner.hidden = !warnings.length;
  banner.textContent = warnings.join('\\n');
}

function renderAudit(records) {
  $('audit-body').innerHTML = '';
  for (const r of records) {
    const denied = r.scope_allowed === false;
    const tr = document.createElement('tr');
    if (denied) tr.className = 'row-denied';
    tr.innerHTML = '<td></td><td></td><td></td><td></td><td></td><td></td>';
    const cells = tr.children;
    cells[0].textContent = r.ts || '';
    cells[1].textContent = r.action || '';
    cells[2].textContent = r.operator || '';
    cells[3].textContent = r.target || '';
    cells[4].textContent = denied ? 'no' : '';
    cells[5].textContent = r.result || '';
    $('audit-body').appendChild(tr);
  }
}

async function refresh() {
  // allSettled + per-section guards: one failing endpoint (rate limit, audit
  // read error, an i2p hiccup) used to abort the whole render *and* kill the
  // auto-refresh forever, because the rejection was unhandled. Each panel now
  // renders from whatever answered, and the failure is shown, not silent.
  let firstError = '';
  const settled = await Promise.allSettled([
    api('GET', '/check'), api('GET', '/bots'), api('GET', '/scope'),
    api('GET', '/queue'), api('GET', '/audit?limit=100'),
    api('GET', '/forum/boards'), api('GET', '/forum/peers'),
    api('GET', '/forum/follows'),
  ]).catch((e) => { firstError = e.message; return []; });
  if (!settled.length) { status('refresh failed: ' + firstError); return; }
  const value = (i) => (settled[i] && settled[i].status === 'fulfilled') ? settled[i].value : null;
  for (const s of settled) {
    if (s.status === 'rejected' && !firstError) firstError = s.reason && s.reason.message || 'request failed';
  }
  const serverStatus = value(0);
  if (!serverStatus) { status('server unreachable: ' + firstError); return; }

  $('server').textContent = serverStatus.i2p_ok ? 'i2p ok' : 'i2p down';
  $('server').className = serverStatus.i2p_ok ? 'state-alive' : 'state-down';
  $('engagement').textContent = 'engagement: ' + (serverStatus.engagement || 'none');
  $('token-source').textContent = 'token: ' + (serverStatus.token_source || 'session');
  // The header used to say only "i2p ok/down"; the sharing surface (magnets
  // configured, peers, last sync outcome) was invisible from the dashboard.
  $('magnet-line').textContent = serverStatus.magnet_file_found
    ? 'magnets: ' + (serverStatus.magnet_links || 0)
    : 'magnets: no file';

  scope = scopeData || {targets: [], ranges: []};
  renderScope(scopeData || {});
  roster = ((bots) || []).map((entry) => ({
    entry, allowed: inScope(entry),
    i2p: entry.toLowerCase().endsWith('.i2p') || entry.toLowerCase().endsWith('.b32.i2p'),
  }));
  renderRoster();
  renderQueue(queue || {});
  renderAudit((audit && audit.records) || []);
  renderI2p(serverStatus, value(5), value(6), value(7));
  status(firstError ? 'refreshed (some panels failed: ' + firstError + ')' : 'refreshed');
}

function renderI2p(status, boards, peers, follows) {
  const lines = [];
  lines.push('router: ' + (serverStatus.i2p_reachable ? 'reachable' : 'unreachable') +
             ' / ' + (serverStatus.i2p_ok ? 'ready' : 'not ready'));
  lines.push('magnet file: ' + (serverStatus.magnet_file_found ? 'found' : 'missing') +
             ', links: ' + (serverStatus.magnet_links || 0));
  lines.push('shared_bots: ' + (serverStatus.shared_bots_folder ? 'present' : 'missing'));
  if (boards) lines.push('boards hosted: ' + (boards.boards || []).join(', '));
  if (peers) lines.push('peers: ' + (peers.peers || []).length +
                        ' (auto-sync: ' + (peers.peers || []).filter((p) => p.auto_sync).length + ')');
  if (follows) lines.push('followed identities: ' + (follows.follows || []).length);
  $('i2p-body').textContent = lines.join('\n');
}

async function i2pSync() {
  try {
    const data = await api('POST', '/forum/sync', {});
    result('synced: ' + (data.accepted || 0) + ' accepted, ' +
           (data.refused || 0) + ' refused' +
           ((data.errors || []).length ? '; ' + data.errors.length + ' error(s)' : ''), true);
    refresh();
  } catch (e) { result(e.message, false); }
}

async function refreshHeartbeat() {
  const data = await api('GET', '/heartbeat');
  if (!data) return;
  lastBeat = new Set(data.alive || []);
  for (const row of roster) row.alive = lastBeat.has(row.entry);
  renderRoster();
  status('heartbeat: ' + (data.count || 0) + ' alive');
}

async function send(cmd, botid) {
  return botid
    ? api('POST', '/sendcmd', {botid, cmd})
    : api('POST', '/runall', {cmd});
}

function confirmFleet(verb) {
  const cmd = $('cmd').value.trim();
  const engagement = (scope.engagement || {}).id || 'unknown engagement';
  return confirm(
    'Engagement ' + engagement + '.\\n\\n' + verb + ' every bot on the roster (' +
    roster.length + ')?\\n\\n' + cmd.slice(0, 200)
  );
}

$('heartbeat').addEventListener('click', refreshHeartbeat);
$('filter').addEventListener('input', renderRoster);
$('use-selected').addEventListener('click', () => {
  if (selected) $('botid').value = selected;
});
$('send').addEventListener('click', async () => {
  const cmd = $('cmd').value.trim(), botid = $('botid').value.trim();
  if (!cmd || !botid) return result('a bot id and a command are required', false);
  try { const data = await send(cmd, botid);
        result('queued for ' + (data.botid || botid), true); } catch (e) { result(e.message, false); }
});
$('runall').addEventListener('click', async () => {
  const cmd = $('cmd').value.trim();
  if (!cmd) return result('a command is required', false);
  if (!confirmFleet('Queue')) return;
  try { await api('POST', '/runall', {cmd});
        result('broadcast command queued', true); } catch (e) { result(e.message, false); }
});
$('push').addEventListener('click', async () => {
  const cmd = $('cmd').value.trim();
  if (!cmd) return result('a command is required', false);
  if (!confirmFleet('Execute on')) return;
  try { const data = await api('POST', '/broadcast', {cmd});
        let text = 'pushed to ' + data.sent + '/' + data.total + ' live bots';
        if ((data.out_of_scope || []).length) text += '; skipped out of scope';
        result(text, true); } catch (e) { result(e.message, false); }
});
$('clear-broadcast').addEventListener('click', async () => {
  try { const data = await api('POST', '/clearcmd', {botid: '*'});
        result(data.cleared ? 'cleared' : 'nothing was queued', !!data.cleared);
  } catch (e) { result(e.message, false); }
});
$('forum-sync').addEventListener('click', i2pSync);
$('forum-post').addEventListener('click', async () => {
  const board = $('forum-board').value.trim(), body = $('forum-body').value.trim();
  if (!board || !body) return result('a board and a body are required', false);
  try { const data = await api('POST', '/forum/posts', {board, body});
        result('posted to ' + (data.board || board), true);
        $('forum-body').value = ''; }
  catch (e) { result(e.message, false); }
});

let seconds = 0;
const auto = $('autorefresh');
function tick() {
  if (auto.checked) {
    if (seconds <= 0) { refresh(); seconds = 10; }
    $('countdown').textContent = seconds + 's';
    seconds--;
  } else { $('countdown').textContent = ''; }
}
setInterval(tick, 1000);
refresh();
"""


def _page(html: str, csrf: str = "") -> Response:
    """Render a full page with the asset URLs and CSRF token filled in."""
    return Response(
        html.format(
            css=url_for("webui.styles"),
            js=url_for("webui.script"),
            csrf=csrf,
            title="dashboard",
            action=url_for("webui.login"),
            totp_action=url_for("webui.login_totp"),
            logout=url_for("webui.logout"),
        ),
        mimetype="text/html",
    )


# --------------------------------------------------------------------------
# operator-mode login helpers
# --------------------------------------------------------------------------

OPERATOR_LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>i2cncit — sign in</title>
<link rel="stylesheet" href="{css}">
</head>
<body class="login">
<main class="login-card">
  <h1>i2cncit <span class="muted">dashboard</span></h1>
  {error}
  <form method="post" action="{action}" autocomplete="off">
    <label for="username">Operator</label>
    <input id="username" name="username" type="text" autofocus required
           autocomplete="username" spellcheck="false">
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required
           autocomplete="current-password">
    <button type="submit">Sign in</button>
  </form>
  <p class="muted small">Sessions are audited. Locking out every browser is a
  password change away.</p>
</main>
</body>
</html>
"""

TOTP_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>i2cncit — two-factor</title>
<link rel="stylesheet" href="{css}">
</head>
<body class="login">
<main class="login-card">
  <h1>i2cncit</h1>
  <p class="muted">{username} — enter the code from your authenticator</p>
  {error}
  <form method="post" action="{totp_action}" autocomplete="off">
    <label for="code">Authenticator code</label>
    <input id="code" name="code" type="text" inputmode="numeric"
           autocomplete="one-time-code" pattern="[0-9]*" maxlength="8"
           required autofocus spellcheck="false">
    <button type="submit">Verify</button>
  </form>
  <p class="muted small">Your password was correct; this step is the second
  factor. A stolen password alone does not sign you in.</p>
</main>
</body>
</html>
"""


def _services():
    """The running services, or ``None`` outside an app context."""
    return current_app.extensions.get("pcnc")


def _store():
    """The operator store, or ``None`` when the database is disabled."""
    services = _services()
    return services.store if services else None


def _operator_store():
    """The operator store, raising if the database is not available."""
    services = _services()
    if services is None or services.store is None:
        abort(503, description="operator database is not available")
    return services.store


def _login_page(store, error: str = "", status: int = 200) -> Response:
    """The right login page for this deployment, with an optional error.

    With operator accounts configured the shared token is *not* offered here:
    one way in per deployment is simpler to reason about than two credentials
    that both grant the dashboard. The shared token keeps working as a bearer
    credential for the CLI, the GUI and the agents.
    """
    body = OPERATOR_LOGIN_HTML if store is not None else LOGIN_HTML
    block = f'<p class="error">{error}</p>' if error else ""
    response = _page(body.replace("{error}", block), csrf="")
    response.status_code = status
    return response


def _totp_page(db_session, username: str, error: str = "") -> Response:
    """The second-factor page.

    The pending session's cookie is set here: the browser needs it to carry the
    session id back into the verification POST, which is what identifies which
    operator is proving themselves. Without this the second step has no session
    to complete and always bails.
    """
    body = TOTP_HTML.replace("{username}", username).replace(
        "{error}", f'<p class="error">{error}</p>' if error else ""
    )
    body = body.replace(
        '<body class="login">',
        f'<body class="login" data-session="{db_session.id}">',
        1,
    )
    response = _page(body, csrf=db_session.csrf_token)
    _set_session_cookie(response, db_session)
    return response


def _set_session_cookie(response: Response, db_session) -> None:
    """Attach the opaque session id to a response as a hardened cookie."""
    response.set_cookie(
        auth_mod.SESSION_COOKIE_NAME,
        db_session.id,
        httponly=True,
        samesite="Strict",
        secure=_request_is_secure(),
        max_age=_session_ttl_minutes() * 60,
        path="/",
    )


def _signed_in(db_session=None) -> Response:
    """Sign in: set the session cookie and the CSRF header for the first call.

    With no operator store there is no database to hold a session, so the page
    gets a per-render CSRF token instead. Every request is already allowed
    through in that mode, so there is nothing for a CSRF token to protect and
    nothing to revoke.
    """
    response = redirect(url_for("webui.dashboard"))
    if db_session is not None:
        _set_session_cookie(response, db_session)
        response.headers["X-CSRF-Token"] = db_session.csrf_token
    else:
        response.headers["X-CSRF-Token"] = secrets.token_urlsafe(24)
    return response


def _request_is_secure() -> bool:
    """True when the request came over TLS, or is tunnelled as if it did."""
    if (request.headers.get("X-Forwarded-Proto") or "").lower() == "https":
        return True
    return request.is_secure


def _session_ttl_minutes() -> int:
    """How long a dashboard session lives, from the settings."""
    services = _services()
    return services.settings.session_ttl_minutes if services else 60


# --------------------------------------------------------------------------
# static assets
# --------------------------------------------------------------------------


@bp.route("/app.css")
def styles() -> Response:
    return Response(APP_CSS, mimetype="text/css")


@bp.route("/app.js")
def script() -> Response:
    return Response(APP_JS, mimetype="text/javascript")


# --------------------------------------------------------------------------
# login / logout
# --------------------------------------------------------------------------


@bp.route("/login", methods=["GET", "POST"])
def login():
    """Sign in with the shared token, or as an operator with 2FA.

    Which form you get depends on the deployment: with no operator accounts
    configured the token box is the way in, which is the historical behaviour.
    Once an operator exists, the dashboard takes a username and password, and a
    TOTP step follows for anyone with a second factor enrolled.
    """
    token = auth_mod.configured_token()
    store = _store()
    store = store if store and store.list_operators() else None

    if request.method in ("GET", "HEAD"):
        # HEAD must land here too: treating any non-GET method as a form POST
        # answered probes and prefetch requests with a 401, because the empty
        # form always "failed" authentication.
        if auth_mod.authed():
            return redirect(url_for("webui.dashboard"))
        return _login_page(store)

    if not LOGIN_LIMIT.allow("login", request.remote_addr or "unknown"):
        LOG.warning("Login throttled for %s", request.remote_addr)
        return _login_page(store, "Too many attempts. Wait a minute.", status=429)

    if store is None:
        # Shared-token mode.
        if not auth_mod.matches(token, request.form.get("token", "")):
            LOG.warning("Failed dashboard login from %s", request.remote_addr)
            return _login_page(None, "That token was not accepted.", status=401)
        LOG.info("Dashboard sign-in (shared token) from %s", request.remote_addr)
        store = _store()
        # With no database there is no session row to create, so the page gets
        # an ephemeral CSRF token instead; every request is already permitted.
        session = store.create_session(None, kind="web") if store is not None else None
        return _signed_in(session)

    # Operator mode: password first.
    username = request.form.get("username", "")
    ok, reason, operator = store.authenticate(
        username, request.form.get("password", "")
    )
    if not ok or operator is None:
        LOG.warning(
            "Failed login for %r from %s (%s)", username, request.remote_addr, reason
        )
        message = "Incorrect username or password."
        if reason == "locked":
            message = "Account locked after too many failed attempts. Try later."
        elif reason == "disabled":
            message = "That account is disabled."
        return _login_page(store, message, status=401)

    if operator.two_factor_required:
        # The pending session records *which* operator is proving themselves,
        # so the second step never trusts a value from the client.
        pending = store.create_session(
            operator.id,
            kind="web",
            pending_totp=True,
            user_agent=request.headers.get("User-Agent"),
            source=request.remote_addr,
            lifetime_minutes=_session_ttl_minutes(),
        )
        LOG.info("Password accepted for %s; awaiting 2FA", operator.username)
        return _totp_page(pending, operator.username)

    db_session = store.create_session(
        operator.id,
        kind="web",
        user_agent=request.headers.get("User-Agent"),
        source=request.remote_addr,
        lifetime_minutes=_session_ttl_minutes(),
    )
    store.touch_login(operator.id)
    LOG.info("Dashboard sign-in: %s", operator.username)
    return _signed_in(db_session)


@bp.route("/login/totp", methods=["POST"])
def login_totp():
    """Complete the second factor for a pending session.

    The operator comes from the session row, never from the form: a hidden
    field is just as forgeable as any other client input.
    """
    store = _store()
    session_id = auth_mod.session_id_from_cookie()
    db_session = store.live_session(session_id) if store else None
    if db_session is None or not db_session.pending_totp or not db_session.operator_id:
        return redirect(url_for("webui.login"))

    operator = store.get_operator_by_id(db_session.operator_id)
    if operator is None:
        store.revoke_session(session_id)
        return redirect(url_for("webui.login"))

    code = request.form.get("code", "")
    if not store.verify_totp(operator, code):
        store.revoke_session(session_id)
        LOG.warning("Failed 2FA for %s", operator.username)
        return _login_page(
            store, "That code was not accepted. Start again.", status=401
        )

    store.complete_pending_totp(session_id, operator.id)
    store.touch_login(operator.id)
    LOG.info("Dashboard sign-in (2FA): %s", operator.username)
    return redirect(url_for("webui.dashboard"))


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    """Sign out: revoke the session row, then drop the cookie.

    Revoking the row is the part that matters — the cookie is only a copy of
    the session id, so a captured cookie stops working the moment this runs,
    rather than living until it expires.
    """
    store = _store()
    context = auth_mod.resolve()
    if store is not None and context.session_id:
        store.revoke_session(context.session_id)
        LOG.info("Dashboard sign-out: %s", context.label)
    response = redirect(url_for("webui.login"))
    response.delete_cookie(
        auth_mod.SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="Strict",
    )
    return response


# --------------------------------------------------------------------------
# dashboard
# --------------------------------------------------------------------------


@bp.route("/")
def dashboard():
    """The dashboard page. Data comes from the JSON API over the session."""
    if not auth_mod.authed():
        return redirect(url_for("webui.login"))
    # The page embeds this session's CSRF token, which the JS sends back on
    # every state-changing call. The access token itself is never rendered.
    csrf = auth_mod.csrf_token() or secrets.token_urlsafe(24)
    page = _page(DASHBOARD_HTML, csrf=csrf)
    page.headers["X-CSRF-Token"] = csrf
    return page
