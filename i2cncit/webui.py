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

from flask import (
    Blueprint,
    Response,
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

function inScope(entry) {
  const targets = (scope.targets || []).map((t) => t.toLowerCase());
  const host = entry.split(':')[0].toLowerCase();
  return targets.includes(entry.toLowerCase()) || targets.includes(host);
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
  const [status, bots, scopeData, queue, audit] = await Promise.all([
    api('GET', '/check'), api('GET', '/bots'), api('GET', '/scope'),
    api('GET', '/queue'), api('GET', '/audit?limit=100'),
  ]);
  if (!status) return;

  $('server').textContent = status.i2p_ok ? 'i2p ok' : 'i2p down';
  $('server').className = status.i2p_ok ? 'state-alive' : 'state-down';
  $('engagement').textContent = 'engagement: ' + (status.engagement || 'none');
  $('token-source').textContent = 'token: ' + (status.token_source || 'session');

  scope = scopeData;
  renderScope(scopeData);
  roster = (bots || []).map((entry) => ({
    entry, allowed: inScope(entry),
    i2p: entry.toLowerCase().endsWith('.i2p') || entry.toLowerCase().endsWith('.b32.i2p'),
  }));
  renderRoster();
  renderQueue(queue);
  renderAudit(audit.records || []);
  status('refreshed');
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
            logout=url_for("webui.logout"),
        ),
        mimetype="text/html",
    )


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
    """Exchange the access token for a signed session cookie."""
    token = auth_mod.configured_token()

    if request.method == "GET":
        if auth_mod.authed(token):
            return redirect(url_for("webui.dashboard"))
        return _page(LOGIN_HTML.replace("{error}", ""), csrf="")

    if not LOGIN_LIMIT.allow("login", request.remote_addr or "unknown"):
        LOG.warning("Login throttled for %s", request.remote_addr)
        return (
            _page(
                LOGIN_HTML.replace(
                    "{error}",
                    '<p class="error">Too many attempts. Wait a minute.</p>',
                ),
                csrf="",
            ),
            429,
        )

    # A browser submits the token in the form body, not a header, so it is
    # compared directly against the configured token.
    presented = request.form.get("token", "")
    if not auth_mod.matches(token, presented):
        LOG.warning("Failed dashboard login from %s", request.remote_addr)
        return (
            _page(
                LOGIN_HTML.replace(
                    "{error}", '<p class="error">That token was not accepted.</p>'
                ),
                csrf="",
            ),
            401,
        )

    csrf = auth_mod.establish_session(token)["csrf"]
    LOG.info("Dashboard sign-in from %s", request.remote_addr)
    response = redirect(url_for("webui.dashboard"))
    response.headers["X-CSRF-Token"] = csrf
    return response


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    auth_mod.clear_session()
    return redirect(url_for("webui.login"))


# --------------------------------------------------------------------------
# dashboard
# --------------------------------------------------------------------------


@bp.route("/")
def dashboard():
    """The dashboard page. Data comes from the JSON API over the session."""
    if not auth_mod.authed(auth_mod.configured_token()):
        return redirect(url_for("webui.login"))
    # The page embeds this session's CSRF token, which the JS sends back on
    # every state-changing call. The access token itself is never rendered.
    page = _page(DASHBOARD_HTML, csrf=auth_mod.csrf_token())
    page.headers["X-CSRF-Token"] = auth_mod.csrf_token()
    return page
