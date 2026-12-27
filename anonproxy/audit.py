"""
Audit dashboard — a self-contained page for reviewing what was anonymized.

Served by the proxy at ``/audit``.  It shows the live ``original → surrogate``
mapping for the current engagement, filterable by entity type, with counts, so
you can verify coverage at a glance during an engagement and export the table
for your evidence trail at close.

Security: the page exposes the reverse lookup, so it is bound to the proxy's
listen address (localhost by default — reach a VPS instance only over the SSH
tunnel) and honours ``ANONPROXY_API_TOKEN`` if set.  Disable entirely with
``ANONPROXY_AUDIT=false``.
"""
from __future__ import annotations

import html
import json


def render_page(engagement: str, token_required: bool, *,
                off_loopback: bool = False, csp_nonce: str = "") -> str:
    # token (if any) is read from the page URL ?token=... and forwarded as a
    # header on the data fetch, so it never needs to be embedded server-side.
    nonce_attr = f' nonce="{html.escape(csp_nonce)}"' if csp_nonce else ""
    eng_js = json.dumps(engagement).replace("<", "\\u003c")
    return (_PAGE.replace("__ENGAGEMENT_JS__", eng_js)
                 .replace("__ENGAGEMENT__", html.escape(engagement))
                 .replace("__TOKEN_REQUIRED__", json.dumps(token_required))
                 .replace("__OFF_LOOPBACK__", json.dumps(bool(off_loopback)))
                 .replace("__NONCE_ATTR__", nonce_attr))


_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Anonproxy audit — __ENGAGEMENT__</title>
<style>
  :root { color-scheme: dark; }
  body { font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
         margin: 0; background: #0d1117; color: #c9d1d9; }
  header { padding: 16px 20px; border-bottom: 1px solid #21262d;
           display: flex; gap: 20px; align-items: baseline; flex-wrap: wrap; }
  h1 { font-size: 16px; margin: 0; color: #58a6ff; }
  .eng { color: #8b949e; }
  .toolbar { padding: 12px 20px; display: flex; gap: 10px; flex-wrap: wrap;
             align-items: center; border-bottom: 1px solid #21262d; }
  input, select, button { background: #161b22; color: #c9d1d9;
            border: 1px solid #30363d; border-radius: 6px; padding: 6px 10px;
            font: inherit; }
  button { cursor: pointer; }
  button:hover { border-color: #58a6ff; }
  .stats { padding: 10px 20px; color: #8b949e; display: flex; gap: 16px;
           flex-wrap: wrap; }
  .pill { background: #161b22; border: 1px solid #30363d; border-radius: 999px;
          padding: 2px 10px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 8px 20px; border-bottom: 1px solid #21262d;
           vertical-align: top; word-break: break-all; }
  th { position: sticky; top: 0; background: #0d1117; color: #8b949e;
       font-weight: 600; cursor: pointer; }
  tr:hover td { background: #11161d; }
  .type { color: #d2a8ff; }
  .orig { color: #ff7b72; }
  .surr { color: #7ee787; }
  .muted { color: #6e7681; }
  .lowconf { color: #d29922; }
  .err { color: #ff7b72; padding: 20px; }
  .warn-banner { display: none; background: #3d1d1d; border-bottom: 1px solid #f85149;
                 color: #ffdcd7; padding: 10px 20px; font-weight: 600; }
  .warn-banner.show { display: block; }
</style>
</head>
<body>
<div id="loopback-warn" class="warn-banner">
  ⚠ Off-loopback access detected: this audit page exposes real client secrets.
  Bind to 127.0.0.1 (reach remote hosts over an SSH tunnel) and set ANONPROXY_API_TOKEN.
</div>
<header>
  <h1>🛡️ Anonproxy audit</h1>
  <span class="eng">engagement: <b>__ENGAGEMENT__</b></span>
  <span class="muted" id="updated"></span>
</header>
<div class="toolbar">
  <input id="q" placeholder="filter (original / surrogate / type)" size="34">
  <select id="type"><option value="">all types</option></select>
  <button id="refresh">↻ refresh</button>
  <button id="csv">⬇ export CSV</button>
  <label class="muted"><input type="checkbox" id="auto"> auto-refresh 5s</label>
  <label class="muted"><input type="checkbox" id="lowonly"> low-confidence only (&lt;0.80)</label>
</div>
<div class="stats" id="stats"></div>
<table>
  <thead><tr>
    <th data-k="entity_type">type</th>
    <th data-k="original">original</th>
    <th data-k="surrogate">surrogate</th>
    <th data-k="confidence">conf</th>
  </tr></thead>
  <tbody id="rows"></tbody>
</table>
<div id="error" class="err"></div>

<script__NONCE_ATTR__>
const TOKEN_REQUIRED = __TOKEN_REQUIRED__;
const SERVER_OFF_LOOPBACK = __OFF_LOOPBACK__;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
if (SERVER_OFF_LOOPBACK || !LOOPBACK_HOSTS.has(location.hostname)) {
  document.getElementById("loopback-warn").classList.add("show");
}
// token via ?token= (legacy) or #token= (preferred — fragments are never sent
// to the server, so they stay out of access logs; they do land in history
// either way, so clear the URL after reading)
const params = new URLSearchParams(location.search);
let token = params.get("token") || "";
if (!token && location.hash.startsWith("#token=")) {
  try { token = decodeURIComponent(location.hash.slice("#token=".length)); }
  catch { token = location.hash.slice("#token=".length); }
}
if (token) {
  params.delete("token");
  const qs = params.toString();
  history.replaceState(null, "", location.pathname + (qs ? "?" + qs : ""));
}
let data = [], sortKey = "entity_type", sortAsc = true, timer = null;

function headers() {
  const h = {};
  if (TOKEN_REQUIRED && token) h["X-Anonproxy-Token"] = token;
  return h;
}

async function load() {
  document.getElementById("error").textContent = "";
  try {
    const [ex, st] = await Promise.all([
      fetch("/anonproxy/export", {headers: headers()}),
      fetch("/anonproxy/stats", {headers: headers()}),
    ]);
    if (!ex.ok) throw new Error("export " + ex.status + (ex.status===401?" — add ?token=…":""));
    data = (await ex.json()).mappings || [];
    renderStats(await st.json());
    populateTypes();
    render();
    document.getElementById("updated").textContent =
      "updated " + new Date().toLocaleTimeString();
  } catch (e) {
    document.getElementById("error").textContent = "Error: " + e.message;
  }
}

function renderStats(s) {
  const el = document.getElementById("stats");
  const parts = [`<span class="pill">total: <b>${s.total||0}</b></span>`];
  if (s.encrypted) parts.push(`<span class="pill">🔒 vault encrypted</span>`);
  // entity types can originate from LLM output parsed out of hostile client
  // traffic — never interpolate them into innerHTML unescaped
  for (const [k, v] of Object.entries(s.by_type || {}))
    parts.push(`<span class="pill">${esc(k)}: ${v}</span>`);
  for (const [k, v] of Object.entries(s.detector_failures || {}))
    if (v) parts.push(`<span class="pill" style="border-color:#f85149;color:#ff7b72">⚠ ${esc(k)} failed ×${v}</span>`);
  el.innerHTML = parts.join("");
}

function populateTypes() {
  const sel = document.getElementById("type");
  const cur = sel.value;
  const types = [...new Set(data.map(d => d.entity_type))].sort();
  sel.innerHTML = '<option value="">all types</option>' +
    types.map(t => `<option ${t===cur?"selected":""}>${esc(t)}</option>`).join("");
}

function render() {
  const q = document.getElementById("q").value.toLowerCase();
  const t = document.getElementById("type").value;
  const lowOnly = document.getElementById("lowonly").checked;
  let rows = data.filter(d =>
    (!t || d.entity_type === t) &&
    (!q || (d.original+d.surrogate+d.entity_type).toLowerCase().includes(q)) &&
    (!lowOnly || (Number(d.confidence ?? 1) < 0.80)));
  rows.sort((a,b) => {
    if (sortKey === "confidence") {
      const d2 = (Number(a.confidence ?? 1) - Number(b.confidence ?? 1));
      return sortAsc ? -d2 : d2;
    }
    const x=(a[sortKey]||"").toString(), y=(b[sortKey]||"").toString();
    return sortAsc ? x.localeCompare(y) : y.localeCompare(x);
  });
  document.getElementById("rows").innerHTML = rows.map(d => `<tr>
    <td class="type">${esc(d.entity_type)}</td>
    <td class="orig">${esc(d.original)}</td>
    <td class="surr">${esc(d.surrogate)}</td>
    <td class="${Number(d.confidence ?? 1) < 0.8 ? "lowconf" : "muted"}">${
      Number(d.confidence ?? 1).toFixed(2)}</td></tr>`).join("") ||
    '<tr><td colspan="4" class="muted">no mappings yet</td></tr>';
}

function esc(s){return (s||"").replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));}

function toCSV() {
  const head = "entity_type,original,surrogate,confidence\n";
  const body = data.map(d =>
    [d.entity_type, d.original, d.surrogate, Number(d.confidence ?? 1).toFixed(2)]
      .map(v => '"'+(v||"").replace(/"/g,'""')+'"').join(",")).join("\n");
  const blob = new Blob([head+body], {type:"text/csv"});
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "anonproxy-" + __ENGAGEMENT_JS__ + ".csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.getElementById("q").oninput = render;
document.getElementById("type").onchange = render;
document.getElementById("lowonly").onchange = render;
document.getElementById("refresh").onclick = load;
document.getElementById("csv").onclick = toCSV;
document.getElementById("auto").onchange = e => {
  clearInterval(timer);
  if (e.target.checked) timer = setInterval(load, 5000);
};
document.querySelectorAll("th[data-k]").forEach(th => th.onclick = () => {
  const k = th.dataset.k;
  sortAsc = sortKey === k ? !sortAsc : true;
  sortKey = k; render();
});
load();
</script>
</body>
</html>"""
