/// Embedded single-page BI explorer served on `GET /` with zero external CDN dependencies.
pub const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>metabase-rs — Lightweight BI Explorer</title>
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-alt: #162032;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #6366f1;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); height: 100vh; display: flex; flex-direction: column; }
  header { display: flex; align-items: center; justify-content: space-between; padding: 10px 18px; background: var(--panel); border-bottom: 1px solid var(--border); gap: 12px; }
  .brand { font-weight: 700; font-size: 16px; display: flex; align-items: center; gap: 8px; }
  .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: rgba(56,189,248,0.16); color: var(--accent); font-weight: 600; }
  .pill.ok { background: rgba(34,197,94,0.16); color: var(--ok); }
  .pill.warn { background: rgba(245,158,11,0.16); color: var(--warn); }
  .auth-bar { display: flex; align-items: center; gap: 8px; font-size: 13px; }
  input, select, textarea, button { font-family: inherit; font-size: 13px; color: var(--text); background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; }
  button { cursor: pointer; background: var(--panel-alt); font-weight: 600; }
  button.primary { background: var(--accent-2); border-color: var(--accent-2); color: #fff; }
  button.primary:hover { filter: brightness(1.1); }
  button:hover { border-color: var(--accent); }
  main { flex: 1; display: grid; grid-template-columns: 270px 1fr; min-height: 0; }
  aside { background: var(--panel-alt); border-right: 1px solid var(--border); overflow-y: auto; padding: 12px; display: flex; flex-direction: column; gap: 14px; }
  h3 { margin: 0 0 8px 0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .tree-table { margin-bottom: 8px; border: 1px solid var(--border); border-radius: 6px; padding: 6px 8px; background: var(--panel); }
  .tree-table-hdr { display: flex; justify-content: space-between; font-weight: 600; cursor: pointer; font-size: 13px; }
  .tree-col { display: flex; justify-content: space-between; font-size: 12px; padding: 2px 0; color: var(--muted); }
  .sem { font-size: 10px; padding: 1px 5px; border-radius: 4px; background: rgba(99,102,241,0.22); color: #a5b4fc; }
  .workspace { display: flex; flex-direction: column; min-height: 0; overflow: hidden; }
  .tabs { display: flex; gap: 6px; padding: 10px 14px; background: var(--panel); border-bottom: 1px solid var(--border); align-items: center; flex-wrap: wrap; }
  .tab { padding: 6px 12px; border-radius: 6px; background: transparent; border: 1px solid transparent; color: var(--muted); }
  .tab.active { background: var(--bg); border-color: var(--border); color: var(--text); }
  .editor-pane { padding: 12px 14px; border-bottom: 1px solid var(--border); background: var(--panel-alt); }
  textarea.sql { width: 100%; height: 110px; font-family: var(--mono); font-size: 13px; resize: vertical; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-top: 8px; }
  .results-pane { flex: 1; display: flex; flex-direction: column; min-height: 0; padding: 12px 14px; overflow: auto; }
  .status-bar { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; font-size: 12px; color: var(--muted); flex-wrap: wrap; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--border); }
  th { background: var(--panel); position: sticky; top: 0; font-weight: 600; cursor: pointer; }
  tr:hover td { background: rgba(56,189,248,0.06); }
  .chart-wrap { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; overflow-x: auto; }
  .error-box { background: rgba(239,68,68,0.14); border: 1px solid var(--err); color: #fecaca; padding: 10px 12px; border-radius: 6px; font-size: 13px; margin-bottom: 10px; display: none; }
  .saved-item { padding: 6px 8px; border-radius: 6px; cursor: pointer; font-size: 12px; border: 1px solid transparent; }
  .saved-item:hover { background: var(--panel); border-color: var(--border); }
  .hidden { display: none; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>metabase-rs</span>
    <span class="pill">Rust BI Engine</span>
    <span id="healthBadge" class="pill ok">healthy</span>
  </div>
  <div class="auth-bar">
    <input id="loginEmail" type="email" value="admin@metabase.local" placeholder="Email" style="width:170px" />
    <input id="loginPass" type="password" value="metabase" placeholder="Password" style="width:110px" />
    <button class="primary" onclick="doLogin()">Sign In</button>
    <span id="userLabel" style="color:var(--muted)">Not signed in</span>
  </div>
</header>

<main>
  <aside>
    <div>
      <h3>Databases &amp; Schema</h3>
      <select id="dbSelect" onchange="loadMetadata()" style="width:100%;margin-bottom:8px"></select>
      <div id="schemaTree"></div>
    </div>
    <div>
      <h3>Saved Cards</h3>
      <div id="cardsList"></div>
    </div>
    <div>
      <h3>Dashboards</h3>
      <div id="dashboardsList"></div>
    </div>
  </aside>

  <section class="workspace">
    <div class="tabs">
      <button id="tabSql" class="tab active" onclick="switchMode('sql')">SQL Editor</button>
      <button id="tabMbql" class="tab" onclick="switchMode('mbql')">MBQL Builder</button>
      <button id="tabDialects" class="tab" onclick="switchMode('dialects')">Multi-Dialect SQL</button>
      <button id="tabActive" class="tab" onclick="switchMode('active')">Active Queries</button>
      <span style="flex:1"></span>
      <label style="font-size:11px;color:var(--muted)">Timeout(ms):</label>
      <input id="queryTimeoutMs" type="number" placeholder="30000" style="width:80px" />
      <button class="primary" onclick="runQuery()">Run Query</button>
      <button id="btnCancelActive" onclick="cancelCurrentQuery()" class="hidden" style="border-color:var(--err);color:#fecaca">Cancel</button>
      <button onclick="saveCard()">Save Card</button>
      <button onclick="exportFormat('csv')">CSV</button>
      <button onclick="exportFormat('json')">JSON</button>
      <button onclick="exportFormat('xlsx')">XLSX</button>
      <button onclick="downloadServerSvg()">SVG</button>
    </div>

    <div id="paneSql" class="editor-pane">
      <textarea id="sqlInput" class="sql">SELECT * FROM sqlite_master WHERE type = 'table' LIMIT 20</textarea>
      <div class="row">
        <label style="font-size:12px;color:var(--muted)">Template Params (JSON):</label>
        <input id="sqlParams" value="{}" style="flex:1;font-family:var(--mono)" />
      </div>
    </div>

    <div id="paneMbql" class="editor-pane hidden">
      <div class="row">
        <label>Table:</label>
        <select id="mbqlTable"></select>
        <label>Agg:</label>
        <select id="mbqlAgg">
          <option value="none">Raw Rows</option>
          <option value="count">COUNT(*)</option>
          <option value="sum">SUM(col)</option>
          <option value="avg">AVG(col)</option>
        </select>
        <label>Agg Col:</label>
        <select id="mbqlAggCol"></select>
        <label>Breakout:</label>
        <select id="mbqlBreakout"></select>
        <label>Limit:</label>
        <input id="mbqlLimit" type="number" value="100" style="width:72px" />
      </div>
      <div class="row">
        <label>Filter Col:</label>
        <select id="mbqlFilterCol"></select>
        <select id="mbqlFilterOp">
          <option value="=">=</option>
          <option value="!=">!=</option>
          <option value=">">&gt;</option>
          <option value="<">&lt;</option>
          <option value="contains">contains</option>
        </select>
        <input id="mbqlFilterVal" placeholder="Filter value (optional)" />
      </div>
    </div>

    <div id="paneDialects" class="editor-pane hidden">
      <div class="row" style="margin-top:0;justify-content:space-between">
        <span style="font-size:12px;color:var(--muted)">Compile current MBQL AST across PostgreSQL, SQLite &amp; MySQL/MariaDB via <code>POST /api/dataset/compile</code></span>
        <button class="primary" onclick="compileAllDialects()">Compile 3 Dialects</button>
      </div>
      <pre id="dialectPreview" style="margin:8px 0 0 0;padding:10px;background:var(--bg);border:1px solid var(--border);border-radius:6px;font-family:var(--mono);font-size:12px;max-height:170px;overflow:auto;white-space:pre-wrap">Click "Compile 3 Dialects" to inspect PostgreSQL ($1), SQLite (?), and MySQL (`backticks` + ?) SQL.</pre>
    </div>

    <div id="paneActive" class="editor-pane hidden">
      <div class="row" style="margin-top:0;justify-content:space-between">
        <span style="font-size:12px;color:var(--muted)">In-flight queries (<code>GET /api/dataset/active</code> &amp; <code>DELETE /api/dataset/cancel/:query_id</code>)</span>
        <button onclick="refreshActiveQueries()">Refresh Active</button>
      </div>
      <div id="activeQueriesList" style="margin-top:8px;font-size:12px;color:var(--muted)">No active queries.</div>
    </div>

    <div class="results-pane">
      <div id="errorBox" class="error-box"></div>
      <div class="status-bar">
        <div id="statusMeta">Run a query to explore your data.</div>
        <div class="row" style="margin:0">
          <button onclick="setViz('table')">Table</button>
          <button onclick="setViz('bar')">Bar</button>
          <button onclick="setViz('line')">Line</button>
          <button onclick="setViz('area')">Area</button>
          <button onclick="setViz('pie')">Pie</button>
          <button onclick="setViz('donut')">Donut</button>
          <button onclick="setViz('kpi_sparkline')">KPI Sparkline</button>
        </div>
      </div>
      <div id="vizTable"></div>
      <div id="vizChart" class="chart-wrap hidden"></div>
    </div>
  </section>
</main>

<script>
let sessionToken = localStorage.getItem('mb_session') || '';
let currentMode = 'sql';
let currentViz = 'table';
let lastDataset = null;
let lastPayload = null;
let lastCardId = null;
let inFlightQueryId = null;
let currentMetadata = null;
let lastSvgObjectUrl = null;

function authHeaders() {
  const h = { 'Content-Type': 'application/json' };
  if (sessionToken) h['X-Metabase-Session'] = sessionToken;
  return h;
}

function showError(msg) {
  const el = document.getElementById('errorBox');
  if (!msg) { el.style.display = 'none'; el.textContent = ''; return; }
  el.textContent = msg;
  el.style.display = 'block';
}

async function doLogin() {
  showError('');
  const username = document.getElementById('loginEmail').value;
  const password = document.getElementById('loginPass').value;
  const res = await fetch('/api/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });
  const data = await res.json();
  if (!res.ok) { showError(data.error || 'Login failed'); return; }
  sessionToken = data.id;
  localStorage.setItem('mb_session', sessionToken);
  await bootstrap();
}

async function bootstrap() {
  try {
    const h = await fetch('/api/health');
    document.getElementById('healthBadge').textContent = h.ok ? 'healthy' : 'error';
  } catch (_) {}

  if (!sessionToken) return;
  const meRes = await fetch('/api/user/current', { headers: authHeaders() });
  if (!meRes.ok) {
    document.getElementById('userLabel').textContent = 'Session expired';
    return;
  }
  const me = await meRes.json();
  document.getElementById('userLabel').textContent = `${me.email}${me.is_superuser ? ' (admin)' : ''}`;
  await Promise.all([loadDatabases(), loadCards(), loadDashboards()]);
}

async function loadDatabases() {
  const res = await fetch('/api/database', { headers: authHeaders() });
  if (!res.ok) return;
  const body = await res.json();
  const sel = document.getElementById('dbSelect');
  sel.innerHTML = '';
  for (const db of (body.data || [])) {
    const opt = document.createElement('option');
    opt.value = db.id;
    opt.textContent = `${db.name} (${db.engine})`;
    sel.appendChild(opt);
  }
  await loadMetadata();
}

async function loadMetadata() {
  const dbId = document.getElementById('dbSelect').value || '1';
  const res = await fetch(`/api/database/${dbId}/metadata`, { headers: authHeaders() });
  if (!res.ok) return;
  currentMetadata = await res.json();
  const tree = document.getElementById('schemaTree');
  tree.innerHTML = '';
  const tblSel = document.getElementById('mbqlTable');
  tblSel.innerHTML = '';
  for (const t of (currentMetadata.tables || [])) {
    const opt = document.createElement('option');
    opt.value = t.name;
    opt.textContent = t.name;
    tblSel.appendChild(opt);

    const card = document.createElement('div');
    card.className = 'tree-table';
    const hdr = document.createElement('div');
    hdr.className = 'tree-table-hdr';
    hdr.innerHTML = `<span>${escapeHtml(t.name)}</span><span style="color:var(--muted)">${t.row_count}</span>`;
    hdr.onclick = () => {
      document.getElementById('sqlInput').value = `SELECT * FROM "${t.name}" LIMIT 50`;
      tblSel.value = t.name;
      populateMbqlColumns();
    };
    card.appendChild(hdr);
    for (const f of (t.fields || [])) {
      const row = document.createElement('div');
      row.className = 'tree-col';
      const sem = f.semantic_type ? `<span class="sem">${escapeHtml(f.semantic_type.replace('type/', ''))}</span>` : '';
      row.innerHTML = `<span>${escapeHtml(f.name)}</span>${sem}`;
      card.appendChild(row);
    }
    tree.appendChild(card);
  }
  tblSel.onchange = populateMbqlColumns;
  populateMbqlColumns();
  if ((currentMetadata.tables || []).length > 0) {
    document.getElementById('sqlInput').value = `SELECT * FROM "${currentMetadata.tables[0].name}" LIMIT 50`;
  }
}

function populateMbqlColumns() {
  const tableName = document.getElementById('mbqlTable').value;
  const tbl = (currentMetadata && currentMetadata.tables || []).find(t => t.name === tableName);
  const cols = tbl ? tbl.fields.map(f => f.name) : [];
  for (const id of ['mbqlAggCol', 'mbqlBreakout', 'mbqlFilterCol']) {
    const sel = document.getElementById(id);
    sel.innerHTML = '<option value="">(none)</option>';
    for (const c of cols) {
      const opt = document.createElement('option');
      opt.value = c;
      opt.textContent = c;
      sel.appendChild(opt);
    }
  }
}

function switchMode(mode) {
  currentMode = mode;
  document.getElementById('tabSql').classList.toggle('active', mode === 'sql');
  document.getElementById('tabMbql').classList.toggle('active', mode === 'mbql');
  document.getElementById('tabDialects').classList.toggle('active', mode === 'dialects');
  document.getElementById('tabActive').classList.toggle('active', mode === 'active');
  document.getElementById('paneSql').classList.toggle('hidden', mode !== 'sql');
  document.getElementById('paneMbql').classList.toggle('hidden', mode !== 'mbql');
  document.getElementById('paneDialects').classList.toggle('hidden', mode !== 'dialects');
  document.getElementById('paneActive').classList.toggle('hidden', mode !== 'active');
  if (mode === 'active') refreshActiveQueries();
}

function buildDatasetRequest() {
  const dbId = parseInt(document.getElementById('dbSelect').value || '1', 10);
  if (currentMode === 'sql') {
    let params = {};
    try { params = JSON.parse(document.getElementById('sqlParams').value || '{}'); } catch (_) {}
    return {
      database: dbId,
      type: 'native',
      native: { query: document.getElementById('sqlInput').value },
      params
    };
  }
  const q = {
    'source-table': document.getElementById('mbqlTable').value,
    limit: parseInt(document.getElementById('mbqlLimit').value || '100', 10)
  };
  const agg = document.getElementById('mbqlAgg').value;
  const aggCol = document.getElementById('mbqlAggCol').value;
  const bo = document.getElementById('mbqlBreakout').value;
  if (agg === 'count') q.aggregation = [['count']];
  else if (agg !== 'none' && aggCol) q.aggregation = [[agg, ['field', aggCol]]];
  if (bo) q.breakout = [['field', bo]];
  const fCol = document.getElementById('mbqlFilterCol').value;
  const fOp = document.getElementById('mbqlFilterOp').value;
  const fVal = document.getElementById('mbqlFilterVal').value;
  if (fCol && fVal !== '') {
    const num = Number(fVal);
    const parsedVal = (!Number.isNaN(num) && fVal.trim() !== '') ? num : fVal;
    q.filter = [fOp, ['field', fCol], parsedVal];
  }
  return { database: dbId, type: 'query', query: q };
}

async function runQuery() {
  showError('');
  const payload = buildDatasetRequest();
  const timeoutRaw = (document.getElementById('queryTimeoutMs').value || '').trim();
  if (timeoutRaw) {
    const tms = parseInt(timeoutRaw, 10);
    if (!Number.isNaN(tms) && tms > 0) payload.statement_timeout_ms = tms;
  }
  const qid = `ui_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
  payload.query_id = qid;
  inFlightQueryId = qid;
  lastPayload = payload;
  lastCardId = null;
  document.getElementById('btnCancelActive').classList.remove('hidden');
  const t0 = performance.now();
  try {
    const res = await fetch('/api/dataset', {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify(payload)
    });
    const cacheHdr = res.headers.get('X-Metabase-Cache') || 'MISS';
    const data = await res.json();
    if (!res.ok) { showError(data.error || `HTTP ${res.status}`); return; }
    lastDataset = data;
    const dt = (performance.now() - t0).toFixed(2);
    document.getElementById('statusMeta').textContent =
      `${data.row_count} rows · ${data.data.cols.length} cols · server ${data.running_time} ms · roundtrip ${dt} ms · cache ${cacheHdr}`;
    await renderViz();
  } finally {
    inFlightQueryId = null;
    document.getElementById('btnCancelActive').classList.add('hidden');
  }
}

async function cancelCurrentQuery() {
  if (!inFlightQueryId) return;
  await cancelQueryById(inFlightQueryId);
}

async function cancelQueryById(qid) {
  const res = await fetch(`/api/dataset/cancel/${encodeURIComponent(qid)}`, {
    method: 'DELETE',
    headers: authHeaders()
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { showError(data.error || `Cancel failed (HTTP ${res.status})`); return; }
  await refreshActiveQueries();
}

async function refreshActiveQueries() {
  const res = await fetch('/api/dataset/active', { headers: authHeaders() });
  if (!res.ok) return;
  const body = await res.json();
  const list = body.active_queries || [];
  const el = document.getElementById('activeQueriesList');
  if (list.length === 0) {
    el.textContent = 'No active in-flight queries.';
    return;
  }
  let html = '<table><thead><tr><th>Query ID</th><th>Dialect</th><th>Elapsed</th><th>SQL Preview</th><th>Action</th></tr></thead><tbody>';
  for (const q of list) {
    html += `<tr><td><code>${escapeHtml(q.query_id)}</code></td><td>${escapeHtml(q.dialect)}</td><td>${q.elapsed_ms} ms</td><td><code>${escapeHtml(q.sql_preview)}</code></td><td><button onclick="cancelQueryById('${escapeHtml(q.query_id)}')">Cancel</button></td></tr>`;
  }
  html += '</tbody></table>';
  el.innerHTML = html;
}

async function compileAllDialects() {
  showError('');
  const prevMode = currentMode;
  currentMode = 'mbql';
  const mbqlReq = buildDatasetRequest();
  currentMode = prevMode;
  const res = await fetch('/api/dataset/compile', {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ mbql: mbqlReq, dialect: 'all' })
  });
  const data = await res.json();
  if (!res.ok) { showError(data.error || `HTTP ${res.status}`); return; }
  const d = data.dialects || {};
  const lines = [];
  for (const name of ['postgres', 'sqlite', 'mysql']) {
    if (d[name]) {
      lines.push(`[${name.toUpperCase()}]\n${d[name].sql}\nparams: ${JSON.stringify(d[name].params)}\n`);
    }
  }
  document.getElementById('dialectPreview').textContent = lines.join('\n');
}

async function downloadServerSvg() {
  showError('');
  const kind = currentViz === 'table' ? 'bar' : currentViz;
  const svgBlob = await fetchServerSvgBlob(kind, 'light');
  if (!svgBlob) return;
  const url = URL.createObjectURL(svgBlob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `chart_${kind}.svg`;
  a.click();
  URL.revokeObjectURL(url);
}

async function fetchServerSvgBlob(kind, theme) {
  let res;
  if (lastCardId !== null) {
    res = await fetch(`/api/card/${lastCardId}/chart.svg?type=${encodeURIComponent(kind)}&theme=${encodeURIComponent(theme)}`, {
      headers: authHeaders()
    });
  } else if (lastPayload) {
    const cleanPayload = Object.assign({}, lastPayload);
    delete cleanPayload.query_id;
    res = await fetch(`/api/dataset/chart.svg?type=${encodeURIComponent(kind)}&theme=${encodeURIComponent(theme)}`, {
      method: 'POST',
      headers: authHeaders(),
      body: JSON.stringify(cleanPayload)
    });
  } else {
    return null;
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    showError(err.error || 'SVG chart rendering failed');
    return null;
  }
  return await res.blob();
}

async function exportFormat(fmt) {
  showError('');
  const payload = buildDatasetRequest();
  const res = await fetch(`/api/dataset/${fmt}`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(payload)
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    showError(err.error || 'Export failed');
    return;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `query_result.${fmt}`;
  a.click();
  URL.revokeObjectURL(url);
}

async function saveCard() {
  const name = prompt('Card name:');
  if (!name) return;
  const payload = buildDatasetRequest();
  const res = await fetch('/api/card', {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ name, dataset_query: payload, display: currentViz })
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showError(err.error || 'Failed to save card');
    return;
  }
  await loadCards();
}

async function loadCards() {
  const res = await fetch('/api/card', { headers: authHeaders() });
  if (!res.ok) return;
  const cards = await res.json();
  const el = document.getElementById('cardsList');
  el.innerHTML = '';
  for (const c of cards) {
    const item = document.createElement('div');
    item.className = 'saved-item';
    item.textContent = `#${c.id} ${c.name}`;
    item.onclick = () => runSavedCard(c.id);
    el.appendChild(item);
  }
}

async function runSavedCard(id) {
  showError('');
  lastCardId = id;
  lastPayload = null;
  const res = await fetch(`/api/card/${id}/query`, {
    method: 'POST',
    headers: authHeaders(),
    body: '{}'
  });
  const data = await res.json();
  if (!res.ok) { showError(data.error || `HTTP ${res.status}`); return; }
  lastDataset = data;
  document.getElementById('statusMeta').textContent = `Card #${id} · ${data.row_count} rows · ${data.running_time} ms`;
  await renderViz();
}

async function loadDashboards() {
  const res = await fetch('/api/dashboard', { headers: authHeaders() });
  if (!res.ok) return;
  const dashes = await res.json();
  const el = document.getElementById('dashboardsList');
  el.innerHTML = '';
  for (const d of dashes) {
    const item = document.createElement('div');
    item.className = 'saved-item';
    item.textContent = `#${d.id} ${d.name} (${(d.dashcards || []).length} cards)`;
    el.appendChild(item);
  }
}

function setViz(mode) {
  currentViz = mode;
  renderViz();
}

async function renderViz() {
  if (!lastDataset) return;
  const tblWrap = document.getElementById('vizTable');
  const chartWrap = document.getElementById('vizChart');
  if (currentViz === 'table') {
    tblWrap.classList.remove('hidden');
    chartWrap.classList.add('hidden');
    renderTable(lastDataset, tblWrap);
  } else {
    tblWrap.classList.add('hidden');
    chartWrap.classList.remove('hidden');
    const blob = await fetchServerSvgBlob(currentViz, 'dark');
    if (blob) {
      if (lastSvgObjectUrl) URL.revokeObjectURL(lastSvgObjectUrl);
      lastSvgObjectUrl = URL.createObjectURL(blob);
      chartWrap.innerHTML = '';
      const img = document.createElement('img');
      img.src = lastSvgObjectUrl;
      img.alt = `Server-rendered ${currentViz} SVG chart`;
      img.style.maxWidth = '100%';
      img.style.display = 'block';
      chartWrap.appendChild(img);
    } else {
      renderSvgChart(lastDataset, chartWrap, currentViz);
    }
  }
}

function renderTable(ds, container) {
  const cols = ds.data.cols || [];
  const rows = ds.data.rows || [];
  let html = '<table><thead><tr>';
  for (const c of cols) html += `<th>${escapeHtml(c.display_name || c.name)}</th>`;
  html += '</tr></thead><tbody>';
  for (const r of rows) {
    html += '<tr>';
    for (const v of r) html += `<td>${v === null ? '<span style="color:var(--muted)">NULL</span>' : escapeHtml(String(v))}</td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

function renderSvgChart(ds, container, kind) {
  const cols = ds.data.cols || [];
  const rows = (ds.data.rows || []).slice(0, 40);
  if (rows.length === 0 || cols.length < 2) {
    container.innerHTML = '<div style="color:var(--muted)">Need at least 2 columns (label + numeric value) to render chart.</div>';
    return;
  }
  const xIdx = 0;
  let yIdx = cols.findIndex((c, i) => i > 0 && rows.some(r => typeof r[i] === 'number'));
  if (yIdx < 0) yIdx = 1;

  const points = rows.map(r => ({ label: String(r[xIdx] ?? ''), val: Number(r[yIdx]) || 0 }));
  const maxVal = Math.max(1, ...points.map(p => p.val));
  const W = Math.max(540, points.length * 48 + 80);
  const H = 280;
  const padL = 56, padB = 42, padT = 20, padR = 20;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  let svg = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">`;
  svg += `<line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT+plotH}" stroke="#475569"/>`;
  svg += `<line x1="${padL}" y1="${padT+plotH}" x2="${padL+plotW}" y2="${padT+plotH}" stroke="#475569"/>`;

  if (kind === 'bar') {
    const bw = Math.max(12, Math.floor(plotW / points.length) - 10);
    points.forEach((p, i) => {
      const h = (p.val / maxVal) * plotH;
      const x = padL + i * (plotW / points.length) + 6;
      const y = padT + plotH - h;
      svg += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw}" height="${h.toFixed(1)}" fill="#38bdf8" rx="3"><title>${escapeHtml(p.label)}: ${p.val}</title></rect>`;
      svg += `<text x="${(x + bw/2).toFixed(1)}" y="${H - 12}" text-anchor="middle" fill="#94a3b8" font-size="11">${escapeHtml(p.label.slice(0, 10))}</text>`;
    });
  } else {
    const coords = points.map((p, i) => {
      const x = padL + (points.length === 1 ? plotW / 2 : (i / (points.length - 1)) * plotW);
      const y = padT + plotH - (p.val / maxVal) * plotH;
      return { x, y, ...p };
    });
    const d = coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
    svg += `<path d="${d}" fill="none" stroke="#6366f1" stroke-width="2.5"/>`;
    for (const c of coords) {
      svg += `<circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4" fill="#38bdf8"><title>${escapeHtml(c.label)}: ${c.val}</title></circle>`;
      svg += `<text x="${c.x.toFixed(1)}" y="${H - 12}" text-anchor="middle" fill="#94a3b8" font-size="11">${escapeHtml(c.label.slice(0, 10))}</text>`;
    }
  }
  svg += `<text x="${padL - 8}" y="${padT + 8}" text-anchor="end" fill="#94a3b8" font-size="11">${maxVal.toFixed(0)}</text>`;
  svg += `<text x="${padL - 8}" y="${padT + plotH}" text-anchor="end" fill="#94a3b8" font-size="11">0</text>`;
  svg += '</svg>';
  container.innerHTML = svg;
}

function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

bootstrap();
</script>
</body>
</html>
"##;
