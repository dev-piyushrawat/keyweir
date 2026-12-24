/**
 * Returns the self-contained, zero-CDN HTML/CSS/JS dashboard for Keyweir.
 * All dynamic data is authenticated via an ephemeral session token passed in the URL hash fragment.
 */
export function renderDashboardHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Keyweir — Zero-Trust Local AI Key Vault & Proxy</title>
<style>
  :root {
    --bg: #080b0f;
    --surface: #0f141b;
    --surface-2: #151c26;
    --border: #1e2836;
    --border-strong: #2b384b;
    --text: #e6edf6;
    --muted: #8a99ad;
    --emerald: #10b981;
    --emerald-dim: rgba(16,185,129,.14);
    --cyan: #22d3ee;
    --amber: #f59e0b;
    --amber-dim: rgba(245,158,11,.14);
    --rose: #f43f5e;
    --rose-dim: rgba(244,63,94,.16);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0; padding: 0;
    background: radial-gradient(1200px 600px at 15% -10%, rgba(16,185,129,.08), transparent 60%),
                radial-gradient(900px 500px at 90% 0%, rgba(34,211,238,.06), transparent 60%),
                var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.5;
    min-height: 100vh;
  }
  button, input, select, textarea {
    font-family: inherit; font-size: 13px; color: var(--text);
  }
  .shell { max-width: 1220px; margin: 0 auto; padding: 20px 24px 60px; }
  .topbar {
    display: flex; align-items: center; justify-content: space-between;
    gap: 16px; padding: 14px 18px;
    background: rgba(15,20,27,.86); backdrop-filter: blur(12px);
    border: 1px solid var(--border); border-radius: 14px;
    position: sticky; top: 12px; z-index: 20;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand-title { font-size: 17px; font-weight: 700; letter-spacing: -.02em; }
  .brand-sub { font-size: 11px; color: var(--muted); font-family: var(--mono); }
  .top-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .pill {
    display: inline-flex; align-items: center; gap: 7px;
    padding: 5px 11px; border-radius: 999px; font-size: 11px;
    font-weight: 600; font-family: var(--mono); letter-spacing: .04em;
    border: 1px solid var(--border);
  }
  .pill.ok { color: var(--emerald); background: var(--emerald-dim); border-color: rgba(16,185,129,.35); }
  .pill.halt { color: var(--rose); background: var(--rose-dim); border-color: rgba(244,63,94,.45); }
  .pill.warn { color: var(--amber); background: var(--amber-dim); border-color: rgba(245,158,11,.35); }
  .pill.info { color: var(--cyan); background: rgba(34,211,238,.12); border-color: rgba(34,211,238,.3); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
  .btn {
    border: 1px solid var(--border-strong); background: var(--surface-2);
    padding: 7px 13px; border-radius: 9px; cursor: pointer; font-weight: 600;
    transition: all .15s ease;
  }
  .btn:hover { border-color: var(--cyan); background: #1a2432; }
  .btn-primary {
    background: linear-gradient(135deg, #059669, #10b981);
    border-color: #10b981; color: #03150e;
  }
  .btn-primary:hover { filter: brightness(1.08); border-color: #34d399; }
  .btn-danger {
    background: var(--rose-dim); border-color: rgba(244,63,94,.45); color: #fda4af;
  }
  .btn-danger:hover { background: rgba(244,63,94,.28); border-color: var(--rose); }
  .btn-sm { padding: 4px 9px; font-size: 12px; border-radius: 7px; }
  .tabs {
    display: flex; gap: 6px; margin: 18px 0; overflow-x: auto; padding-bottom: 4px;
  }
  .tab {
    background: transparent; border: 1px solid transparent; color: var(--muted);
    padding: 8px 14px; border-radius: 9px; cursor: pointer; font-weight: 600;
    white-space: nowrap; transition: all .15s;
  }
  .tab:hover { color: var(--text); background: var(--surface); }
  .tab.active {
    color: var(--text); background: var(--surface);
    border-color: var(--border-strong);
    box-shadow: inset 0 -2px 0 var(--emerald);
  }
  .panel { display: none; }
  .panel.active { display: block; animation: fadeIn .16s ease; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(3px); } to { opacity: 1; transform: translateY(0); } }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 13px; padding: 18px;
  }
  .card-title { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; font-weight: 700; margin-bottom: 8px; }
  .kpi { font-size: 28px; font-weight: 800; letter-spacing: -.03em; font-family: var(--mono); }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .section-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; flex-wrap: wrap; }
  .section-head h2 { margin: 0; font-size: 16px; letter-spacing: -.01em; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th {
    text-align: left; padding: 9px 10px; color: var(--muted);
    font-size: 11px; text-transform: uppercase; letter-spacing: .05em;
    border-bottom: 1px solid var(--border);
  }
  td { padding: 10px; border-bottom: 1px solid rgba(30,40,54,.65); vertical-align: middle; }
  tr:last-child td { border-bottom: none; }
  code, .mono { font-family: var(--mono); font-size: 12px; }
  .code-box {
    background: #06090d; border: 1px solid var(--border);
    border-radius: 9px; padding: 11px 13px; font-family: var(--mono);
    font-size: 12px; color: #a7f3d0; overflow-x: auto; white-space: pre;
  }
  .form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 11px; margin-bottom: 12px; }
  label { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: var(--muted); font-weight: 600; }
  input, select, textarea {
    background: #090d13; border: 1px solid var(--border-strong);
    border-radius: 8px; padding: 8px 10px; outline: none;
  }
  input:focus, select:focus, textarea:focus { border-color: var(--emerald); }
  textarea { min-height: 120px; font-family: var(--mono); font-size: 12px; resize: vertical; }
  .token-reveal {
    margin-top: 12px; padding: 12px 14px; border-radius: 10px;
    background: rgba(16,185,129,.1); border: 1px solid rgba(16,185,129,.4);
  }
  .bar { height: 6px; border-radius: 999px; background: #1a2330; overflow: hidden; margin-top: 5px; }
  .bar > span { display: block; height: 100%; background: linear-gradient(90deg, var(--emerald), var(--cyan)); }
  .toast {
    position: fixed; bottom: 20px; right: 20px; padding: 11px 16px;
    background: #131c28; border: 1px solid var(--border-strong); border-radius: 10px;
    font-size: 13px; box-shadow: 0 12px 30px rgba(0,0,0,.45);
    opacity: 0; pointer-events: none; transition: opacity .2s ease; z-index: 99;
  }
  .toast.show { opacity: 1; }
  .empty { color: var(--muted); padding: 26px 10px; text-align: center; font-size: 13px; }
  .lock-screen {
    max-width: 460px; margin: 14vh auto; text-align: center;
    background: var(--surface); border: 1px solid var(--border-strong);
    border-radius: 16px; padding: 30px;
  }
  .checkbox-row { display: flex; flex-wrap: wrap; gap: 10px; margin: 8px 0 12px; }
  .chip-check {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 5px 10px; border: 1px solid var(--border-strong);
    border-radius: 8px; background: #0a0f16; cursor: pointer; font-size: 12px; color: var(--text);
  }
  .chip-check input { margin: 0; }
</style>
</head>
<body>
<div id="lockScreen" class="lock-screen" style="display:none">
  <h2>Session Token Required</h2>
  <p style="color:var(--muted)">Open the full URL printed by <code>keyweir ui</code> (including <code>#token=...</code>) or paste your session token below.</p>
  <input id="manualToken" type="password" placeholder="Paste session token..." style="width:100%;margin:12px 0" />
  <button class="btn btn-primary" style="width:100%" onclick="saveManualToken()">Unlock Dashboard</button>
</div>

<div id="app" class="shell" style="display:none">
  <header class="topbar">
    <div class="brand">
      <svg width="34" height="34" viewBox="0 0 36 36" fill="none" aria-hidden="true">
        <rect x="2" y="2" width="32" height="32" rx="9" fill="#0d1814" stroke="#10b981" stroke-width="1.8"/>
        <path d="M9 11h18M9 18h18M9 25h18" stroke="#1e3a30" stroke-width="2" stroke-linecap="round"/>
        <path d="M13 8v20M23 8v20" stroke="#22d3ee" stroke-width="2.2" stroke-linecap="round"/>
        <circle cx="18" cy="18" r="4" fill="#10b981"/>
      </svg>
      <div>
        <div class="brand-title">Keyweir</div>
        <div class="brand-sub" id="proxyBadge">zero-trust local key vault &amp; proxy</div>
      </div>
    </div>
    <div class="top-actions">
      <span id="statusPill" class="pill ok"><span class="dot"></span>PROTECTED</span>
      <button class="btn btn-sm" onclick="refreshAll()">Refresh</button>
      <button id="killBtn" class="btn btn-danger btn-sm" onclick="toggleKillSwitch()">Emergency Halt</button>
    </div>
  </header>

  <nav class="tabs" role="tablist">
    <button class="tab active" data-tab="overview">Overview</button>
    <button class="tab" data-tab="vault">Vault</button>
    <button class="tab" data-tab="grants">Grants</button>
    <button class="tab" data-tab="traces">Live Traces</button>
    <button class="tab" data-tab="scanner">Leak Scanner</button>
    <button class="tab" data-tab="sync">MCP Sync &amp; Bridges</button>
  </nav>

  <!-- OVERVIEW -->
  <section id="tab-overview" class="panel active">
    <div class="grid-4" style="margin-bottom:16px">
      <div class="card"><div class="card-title">Vault Secrets</div><div class="kpi" id="kpiSecrets">0</div><div class="kpi-sub">AES-256-GCM encrypted at rest</div></div>
      <div class="card"><div class="card-title">Active Grants</div><div class="kpi" id="kpiGrants">0</div><div class="kpi-sub">SHA-256 hashed agent tokens</div></div>
      <div class="card"><div class="card-title">Estimated Spend</div><div class="kpi" id="kpiSpend">$0.00</div><div class="kpi-sub" id="kpiRequests">0 proxied requests</div></div>
      <div class="card"><div class="card-title">Threats Stopped</div><div class="kpi" id="kpiStopped" style="color:var(--emerald)">0</div><div class="kpi-sub" id="kpiAudit">Audit chain: verifying…</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="section-head"><h2>Drop-In Zero-Leak Proxy</h2><span class="pill info" id="proxyUrlPill">loopback</span></div>
        <p style="color:var(--muted);margin-top:0">Point any AI SDK or agent at Keyweir using a scoped grant token (<code>kw_ag_...</code>). Real API keys stay encrypted in RAM and never enter agent context.</p>
        <div class="code-box" id="proxySnippet">OPENAI_BASE_URL=http://127.0.0.1:4747/v1/proxy/openai/v1
OPENAI_API_KEY=kw_ag_YOUR_SCOPED_GRANT</div>
        <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap">
          <button class="btn btn-sm" onclick="copyText(document.getElementById('proxySnippet').textContent)">Copy Env Snippet</button>
          <button class="btn btn-sm" onclick="verifyAuditChain()">Verify Audit Chain</button>
        </div>
      </div>
      <div class="card">
        <div class="section-head"><h2>Recent Activity</h2><span class="pill info">HMAC chained</span></div>
        <div id="activityBars" style="min-height:110px"></div>
      </div>
    </div>
  </section>

  <!-- VAULT -->
  <section id="tab-vault" class="panel">
    <div class="card" style="margin-bottom:16px">
      <div class="section-head"><h2>Add or Rotate Secret</h2><span class="pill ok">Never returned plaintext</span></div>
      <div class="form-grid">
        <label>Handle Name <input id="secName" placeholder="e.g. openai, github, meshy" /></label>
        <label>Provider
          <select id="secProvider" onchange="applyProviderDefaults()">
            <option value="openai">OpenAI</option>
            <option value="anthropic">Anthropic</option>
            <option value="gemini">Google Gemini</option>
            <option value="openrouter">OpenRouter</option>
            <option value="groq">Groq</option>
            <option value="xai">xAI</option>
            <option value="deepseek">DeepSeek</option>
            <option value="github">GitHub</option>
            <option value="huggingface">Hugging Face</option>
            <option value="meshy">Meshy (3D)</option>
            <option value="tripo">Tripo3D</option>
            <option value="replicate">Replicate</option>
            <option value="elevenlabs">ElevenLabs</option>
            <option value="stripe">Stripe</option>
            <option value="custom">Custom API</option>
          </select>
        </label>
        <label>Secret Value <input id="secValue" type="password" placeholder="Paste API key..." autocomplete="off" /></label>
        <label>Allowed Hosts (comma sep.) <input id="secHosts" placeholder="api.openai.com" /></label>
      </div>
      <button class="btn btn-primary" onclick="addSecret()">Seal Into Vault</button>
    </div>
    <div class="card">
      <div class="section-head"><h2>Encrypted Handles</h2></div>
      <div id="secretsTable"></div>
    </div>
  </section>

  <!-- GRANTS -->
  <section id="tab-grants" class="panel">
    <div class="card" style="margin-bottom:16px">
      <div class="section-head"><h2>Mint Scoped Agent Grant</h2></div>
      <div class="form-grid">
        <label>Agent / Grant Name <input id="grName" placeholder="e.g. claude-code, godot-bot" /></label>
        <label>Allowed Hosts (optional) <input id="grHosts" placeholder="auto from selected secrets" /></label>
        <label>Rate Limit (req/min) <input id="grRpm" type="number" value="60" min="0" /></label>
        <label>Budget Cap (USD, 0=none) <input id="grBudget" type="number" step="0.1" value="5" min="0" /></label>
        <label>TTL Hours (0=no expiry) <input id="grTtlHours" type="number" value="24" min="0" /></label>
      </div>
      <div style="font-size:12px;color:var(--muted);font-weight:600">Allowed Secret Handles</div>
      <div id="grSecretChecks" class="checkbox-row"></div>
      <button class="btn btn-primary" onclick="createGrant()">Create Grant Token</button>
      <div id="grantTokenBox" class="token-reveal" style="display:none"></div>
    </div>
    <div class="card">
      <div class="section-head"><h2>Active &amp; Revoked Grants</h2></div>
      <div id="grantsTable"></div>
    </div>
  </section>

  <!-- LIVE TRACES -->
  <section id="tab-traces" class="panel">
    <div class="card">
      <div class="section-head">
        <h2>Audit &amp; Proxy Traces</h2>
        <div style="display:flex;gap:8px;align-items:center">
          <select id="traceFilter" onchange="renderTraces()">
            <option value="all">All events</option>
            <option value="blocked">Blocked only</option>
            <option value="scrubbed">Scrubbed only</option>
            <option value="proxy">Proxy traffic</option>
            <option value="mcp">MCP / Bridge</option>
          </select>
          <button class="btn btn-sm" onclick="verifyAuditChain()">Verify HMAC Chain</button>
        </div>
      </div>
      <div id="tracesTable"></div>
    </div>
  </section>

  <!-- LEAK SCANNER -->
  <section id="tab-scanner" class="panel">
    <div class="card" style="margin-bottom:16px">
      <div class="section-head"><h2>Zero-Leak Secret Scanner</h2></div>
      <div class="form-grid">
        <label>Workspace Path <input id="scanPath" value="." placeholder="Folder path to scan" /></label>
        <label style="justify-content:flex-end;flex-direction:row;align-items:center;gap:8px;padding-bottom:8px">
          <input id="scanAiConfigs" type="checkbox" checked /> Include AI Editor Configs (Claude, Cursor, Gemini…)
        </label>
      </div>
      <button class="btn btn-primary" onclick="runLeakScan()">Scan for Exposed Keys</button>
    </div>
    <div class="card">
      <div class="section-head"><h2>Masked Findings</h2><span id="scanSummary" class="pill info">Ready</span></div>
      <div id="scanResults"><div class="empty">Run a scan to inspect workspaces and AI client configs safely.</div></div>
    </div>
  </section>

  <!-- MCP SYNC & BRIDGES -->
  <section id="tab-sync" class="panel">
    <div class="grid-2">
      <div class="card">
        <div class="section-head"><h2>Detected AI Clients</h2></div>
        <div id="clientsTable"></div>
      </div>
      <div class="card">
        <div class="section-head"><h2>Plugin &amp; 3D/Game Bridge Builder</h2></div>
        <p style="color:var(--muted);margin-top:0">Generate a schema-validated, zero-shell-injection <code>keyweir.bridge.json</code> MCP manifest for Blender, Godot, REST APIs, or automation scripts.</p>
        <div class="form-grid">
          <label>Starter Template
            <select id="bridgeTemplate">
              <option value="blender-headless">Blender Headless (3D)</option>
              <option value="godot-cli">Godot CLI (Game Dev)</option>
              <option value="rest-api">REST / Meshy 3D API</option>
              <option value="script-runner">Local Script Automation</option>
            </select>
          </label>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
          <button class="btn btn-primary btn-sm" onclick="previewBridgeTemplate()">Preview Manifest</button>
          <button class="btn btn-sm" onclick="copyText(document.getElementById('bridgeJson').value)">Copy JSON</button>
        </div>
        <textarea id="bridgeJson" placeholder="Click Preview Manifest to generate a starter bridge..."></textarea>
      </div>
    </div>
  </section>
</div>

<div id="toast" class="toast"></div>

<script>
const hashParams = new URLSearchParams(location.hash.slice(1));
let SESSION_TOKEN = hashParams.get("token") || sessionStorage.getItem("kw_token") || "";
if (hashParams.get("token")) {
  sessionStorage.setItem("kw_token", SESSION_TOKEN);
  history.replaceState(null, "", location.pathname);
}

let state = { secrets: [], grants: [], events: [], settings: {}, clients: [], proxyUrl: "" };
const PROVIDER_HOSTS = {
  openai: "api.openai.com", anthropic: "api.anthropic.com",
  gemini: "generativelanguage.googleapis.com", openrouter: "openrouter.ai",
  groq: "api.groq.com", xai: "api.x.ai", deepseek: "api.deepseek.com",
  github: "api.github.com", huggingface: "router.huggingface.co",
  meshy: "api.meshy.ai", tripo: "api.tripo3d.ai", replicate: "api.replicate.com",
  elevenlabs: "api.elevenlabs.io", stripe: "api.stripe.com", custom: ""
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 2600);
}
function copyText(txt) {
  if (!txt) return;
  navigator.clipboard.writeText(txt).then(() => toast("Copied to clipboard")).catch(() => toast("Copy failed"));
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: {
      "content-type": "application/json",
      "x-keyweir-session": SESSION_TOKEN,
      ...(opts.headers || {})
    }
  });
  if (res.status === 401) {
    document.getElementById("app").style.display = "none";
    document.getElementById("lockScreen").style.display = "block";
    throw new Error("Unauthorized");
  }
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function saveManualToken() {
  SESSION_TOKEN = document.getElementById("manualToken").value.trim();
  sessionStorage.setItem("kw_token", SESSION_TOKEN);
  boot();
}

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

function applyProviderDefaults() {
  const p = document.getElementById("secProvider").value;
  document.getElementById("secHosts").value = PROVIDER_HOSTS[p] || "";
}

async function refreshAll() {
  try {
    const overview = await api("/api/overview");
    state = { ...state, ...overview };
    renderAll();
  } catch (e) {
    if (e.message !== "Unauthorized") toast(e.message);
  }
}

function renderAll() {
  const halted = !!state.settings?.killSwitch;
  const pill = document.getElementById("statusPill");
  const killBtn = document.getElementById("killBtn");
  if (halted) {
    pill.className = "pill halt";
    pill.innerHTML = '<span class="dot"></span>HALTED';
    killBtn.textContent = "Resume Traffic";
    killBtn.className = "btn btn-primary btn-sm";
  } else {
    pill.className = "pill ok";
    pill.innerHTML = '<span class="dot"></span>PROTECTED';
    killBtn.textContent = "Emergency Halt";
    killBtn.className = "btn btn-danger btn-sm";
  }

  document.getElementById("kpiSecrets").textContent = String(state.secrets.length);
  const activeGrants = state.grants.filter(g => !g.revoked).length;
  document.getElementById("kpiGrants").textContent = String(activeGrants);
  const totalSpend = state.grants.reduce((sum, g) => sum + (g.spendUsd || 0), 0);
  const totalReq = state.grants.reduce((sum, g) => sum + (g.requestsUsed || 0), 0);
  document.getElementById("kpiSpend").textContent = "$" + totalSpend.toFixed(4);
  document.getElementById("kpiRequests").textContent = totalReq + " proxied requests";
  const blocked = state.events.filter(e => String(e.kind).includes("blocked")).length;
  const scrubbed = state.events.reduce((s, e) => s + (e.redactionCount || 0), 0);
  document.getElementById("kpiStopped").textContent = String(blocked + scrubbed);
  document.getElementById("kpiAudit").textContent =
    state.auditStatus?.valid ? ("Audit HMAC valid (" + state.auditStatus.count + ")") : "Audit chain WARNING!";

  const pUrl = state.proxyUrl || "http://127.0.0.1:4747";
  document.getElementById("proxyUrlPill").textContent = pUrl;
  document.getElementById("proxyBadge").textContent = "local proxy • " + pUrl;
  document.getElementById("proxySnippet").textContent =
    "OPENAI_BASE_URL=" + pUrl + "/v1/proxy/openai/v1\\n" +
    "ANTHROPIC_BASE_URL=" + pUrl + "/v1/proxy/anthropic\\n" +
    "OPENAI_API_KEY=kw_ag_YOUR_SCOPED_GRANT";

  renderActivityChart();
  renderSecrets();
  renderGrants();
  renderTraces();
  renderClients();
}

function renderActivityChart() {
  const el = document.getElementById("activityBars");
  const buckets = Array.from({ length: 12 }, (_, i) => ({ ok: 0, block: 0 }));
  const now = Date.now();
  for (const ev of state.events) {
    const ageMin = (now - new Date(ev.timestamp).getTime()) / 60000;
    const idx = 11 - Math.min(11, Math.max(0, Math.floor(ageMin / 5)));
    if (String(ev.kind).includes("blocked")) buckets[idx].block++;
    else buckets[idx].ok++;
  }
  const maxVal = Math.max(1, ...buckets.map(b => b.ok + b.block));
  const bars = buckets.map((b, i) => {
    const okH = Math.round((b.ok / maxVal) * 80);
    const blH = Math.round((b.block / maxVal) * 80);
    const x = 14 + i * 34;
    return '<rect x="' + x + '" y="' + (90 - okH) + '" width="18" height="' + okH + '" rx="4" fill="#10b981" opacity="0.85"/>' +
           '<rect x="' + x + '" y="' + (90 - okH - blH) + '" width="18" height="' + blH + '" rx="4" fill="#f43f5e"/>';
  }).join("");
  el.innerHTML = '<svg viewBox="0 0 430 105" style="width:100%;height:110px">' +
    '<line x1="8" y1="91" x2="422" y2="91" stroke="#1e2836" stroke-width="1"/>' +
    bars + '</svg><div style="font-size:11px;color:var(--muted)">Last 60 min (5-min buckets) • <span style="color:var(--emerald)">allowed</span> / <span style="color:var(--rose)">blocked</span></div>';
}

function renderSecrets() {
  const el = document.getElementById("secretsTable");
  if (!state.secrets.length) {
    el.innerHTML = '<div class="empty">No secrets stored yet. Seal your first API key above.</div>';
  } else {
    el.innerHTML = '<table><thead><tr><th>Handle</th><th>Provider</th><th>Fingerprint</th><th>Allowed Hosts</th><th>Actions</th></tr></thead><tbody>' +
      state.secrets.map(s => '<tr>' +
        '<td><code>kwref://' + esc(s.name) + '</code></td>' +
        '<td><span class="pill info">' + esc(s.provider) + '</span></td>' +
        '<td><code>' + esc(s.fingerprint) + '</code></td>' +
        '<td><code>' + esc((s.allowedHosts || []).join(", ") || "none") + '</code></td>' +
        '<td><button class="btn btn-sm" onclick="copyText(\\'kwref://' + esc(s.name) + '\\')">Copy Ref</button> ' +
        '<button class="btn btn-danger btn-sm" onclick="deleteSecret(\\'' + esc(s.name) + '\\')">Delete</button></td>' +
      '</tr>').join("") + '</tbody></table>';
  }
  const checks = document.getElementById("grSecretChecks");
  if (!state.secrets.length) {
    checks.innerHTML = '<span style="color:var(--muted);font-size:12px">Add a secret in the Vault tab first.</span>';
  } else {
    checks.innerHTML = state.secrets.map(s =>
      '<label class="chip-check"><input type="checkbox" class="gr-sec-cb" value="' + esc(s.name) + '" checked /> ' + esc(s.name) + '</label>'
    ).join("");
  }
}

function renderGrants() {
  const el = document.getElementById("grantsTable");
  if (!state.grants.length) {
    el.innerHTML = '<div class="empty">No scoped agent grants minted yet.</div>';
    return;
  }
  el.innerHTML = '<table><thead><tr><th>Name</th><th>Token Hint</th><th>Secrets</th><th>Usage / Budget</th><th>Status</th><th>Action</th></tr></thead><tbody>' +
    state.grants.map(g => {
      const pct = g.maxBudgetUsd > 0 ? Math.min(100, (g.spendUsd / g.maxBudgetUsd) * 100) : 0;
      return '<tr>' +
        '<td><strong>' + esc(g.name) + '</strong><div style="font-size:11px;color:var(--muted)">' + esc((g.allowedHosts || []).join(", ")) + '</div></td>' +
        '<td><code>' + esc(g.tokenHint) + '</code></td>' +
        '<td><code>' + esc((g.allowedSecrets || []).join(", ")) + '</code></td>' +
        '<td><span class="mono">' + g.requestsUsed + ' req • $' + Number(g.spendUsd || 0).toFixed(4) + (g.maxBudgetUsd > 0 ? (' / $' + g.maxBudgetUsd) : '') + '</span>' +
        (g.maxBudgetUsd > 0 ? '<div class="bar"><span style="width:' + pct + '%"></span></div>' : '') + '</td>' +
        '<td>' + (g.revoked ? '<span class="pill halt">REVOKED</span>' : '<span class="pill ok">ACTIVE</span>') + '</td>' +
        '<td>' + (!g.revoked ? '<button class="btn btn-danger btn-sm" onclick="revokeGrant(\\'' + esc(g.id) + '\\')">Revoke</button>' : '<button class="btn btn-sm" onclick="deleteGrant(\\'' + esc(g.id) + '\\')">Delete</button>') + '</td>' +
      '</tr>';
    }).join("") + '</tbody></table>';
}

function renderTraces() {
  const filter = document.getElementById("traceFilter").value;
  let list = state.events || [];
  if (filter === "blocked") list = list.filter(e => String(e.kind).includes("blocked"));
  if (filter === "scrubbed") list = list.filter(e => (e.redactionCount || 0) > 0);
  if (filter === "proxy") list = list.filter(e => String(e.kind).startsWith("proxy"));
  if (filter === "mcp") list = list.filter(e => String(e.kind).startsWith("mcp") || String(e.kind).startsWith("bridge"));

  const el = document.getElementById("tracesTable");
  if (!list.length) {
    el.innerHTML = '<div class="empty">No matching audit traces yet.</div>';
    return;
  }
  el.innerHTML = '<table><thead><tr><th>Time</th><th>Kind</th><th>Grant / Handle</th><th>Target</th><th>Status</th><th>Cost / Redact</th></tr></thead><tbody>' +
    list.slice(0, 80).map(e => {
      const blocked = String(e.kind).includes("blocked");
      return '<tr>' +
        '<td><code>' + esc(new Date(e.timestamp).toLocaleTimeString()) + '</code></td>' +
        '<td><span class="pill ' + (blocked ? "halt" : "info") + '">' + esc(e.kind) + '</span></td>' +
        '<td>' + esc(e.grantName || "—") + '<div class="mono" style="color:var(--muted)">' + esc(e.secretName || "") + '</div></td>' +
        '<td><code>' + esc((e.method ? e.method + " " : "") + (e.host || "") + (e.path || e.detail || "")) + '</code>' +
        (e.blockedReason ? '<div style="font-size:11px;color:#fda4af">' + esc(e.blockedReason) + '</div>' : '') + '</td>' +
        '<td><code>' + esc(e.statusCode ?? "—") + '</code>' + (e.latencyMs ? ' <span style="color:var(--muted);font-size:11px">' + e.latencyMs + 'ms</span>' : '') + '</td>' +
        '<td>' + (e.estimatedCostUsd ? ('<span class="mono">$' + e.estimatedCostUsd.toFixed(5) + '</span> ') : '') +
        (e.redactionCount ? '<span class="pill warn">' + e.redactionCount + ' scrubbed</span>' : '') + '</td>' +
      '</tr>';
    }).join("") + '</tbody></table>';
}

function renderClients() {
  const el = document.getElementById("clientsTable");
  if (!state.clients.length) {
    el.innerHTML = '<div class="empty">No AI clients detected yet.</div>';
    return;
  }
  el.innerHTML = '<table><thead><tr><th>Client</th><th>Status</th><th>Plaintext Leaks</th><th>Action</th></tr></thead><tbody>' +
    state.clients.map(c => '<tr>' +
      '<td><strong>' + esc(c.label) + '</strong><div class="mono" style="color:var(--muted);font-size:11px">' + esc(c.configPath) + '</div></td>' +
      '<td>' + (c.hasKeyweir ? '<span class="pill ok">SYNCED</span>' : c.exists ? '<span class="pill warn">FOUND</span>' : '<span class="pill">NOT FOUND</span>') + '</td>' +
      '<td>' + (c.plaintextKeyCount > 0 ? '<span class="pill halt">' + c.plaintextKeyCount + ' keys</span>' : '<span class="pill ok">0</span>') + '</td>' +
      '<td><button class="btn btn-sm" onclick="syncClient(\\'' + esc(c.id) + '\\')">Sync</button></td>' +
    '</tr>').join("") + '</tbody></table>';
}

async function toggleKillSwitch() {
  const next = !state.settings?.killSwitch;
  await api("/api/kill-switch", { method: "POST", body: JSON.stringify({ enabled: next }) });
  toast(next ? "Emergency halt activated" : "Proxy traffic resumed");
  refreshAll();
}

async function addSecret() {
  const name = document.getElementById("secName").value.trim();
  const value = document.getElementById("secValue").value;
  const provider = document.getElementById("secProvider").value;
  const allowedHosts = document.getElementById("secHosts").value.split(",").map(s => s.trim()).filter(Boolean);
  if (!name || !value) return toast("Handle name and secret value are required.");
  await api("/api/secrets", { method: "POST", body: JSON.stringify({ name, value, provider, allowedHosts }) });
  document.getElementById("secValue").value = "";
  toast("Encrypted & sealed kwref://" + name);
  refreshAll();
}

async function deleteSecret(name) {
  await api("/api/secrets/" + encodeURIComponent(name), { method: "DELETE" });
  toast("Deleted " + name);
  refreshAll();
}

async function createGrant() {
  const name = document.getElementById("grName").value.trim();
  const allowedSecrets = [...document.querySelectorAll(".gr-sec-cb:checked")].map(c => c.value);
  const allowedHosts = document.getElementById("grHosts").value.split(",").map(s => s.trim()).filter(Boolean);
  const maxRequestsPerMinute = Number(document.getElementById("grRpm").value) || 0;
  const maxBudgetUsd = Number(document.getElementById("grBudget").value) || 0;
  const ttlHours = Number(document.getElementById("grTtlHours").value) || 0;
  if (!name || !allowedSecrets.length) return toast("Enter a name and select at least one secret.");
  const res = await api("/api/grants", {
    method: "POST",
    body: JSON.stringify({ name, allowedSecrets, allowedHosts, maxRequestsPerMinute, maxBudgetUsd, ttlSeconds: ttlHours > 0 ? ttlHours * 3600 : null })
  });
  const box = document.getElementById("grantTokenBox");
  box.style.display = "block";
  box.innerHTML = '<strong>Copy this scoped grant token now (shown once only):</strong>' +
    '<div class="code-box" style="margin-top:8px">' + esc(res.rawToken) + '</div>' +
    '<button class="btn btn-primary btn-sm" style="margin-top:8px" onclick="copyText(\\'' + esc(res.rawToken) + '\\')">Copy Token</button>';
  toast("Grant minted for " + name);
  refreshAll();
}

async function revokeGrant(id) {
  await api("/api/grants/" + encodeURIComponent(id) + "/revoke", { method: "POST" });
  toast("Grant revoked immediately");
  refreshAll();
}

async function deleteGrant(id) {
  await api("/api/grants/" + encodeURIComponent(id), { method: "DELETE" });
  toast("Grant removed");
  refreshAll();
}

async function runLeakScan() {
  const targetDir = document.getElementById("scanPath").value.trim() || ".";
  const includeAiConfigs = document.getElementById("scanAiConfigs").checked;
  document.getElementById("scanSummary").textContent = "Scanning…";
  const report = await api("/api/scan", { method: "POST", body: JSON.stringify({ targetDir, includeAiConfigs }) });
  const sum = document.getElementById("scanSummary");
  sum.textContent = report.findings.length + " finding(s) in " + report.filesScanned + " files + " + report.aiConfigsScanned + " AI configs";
  sum.className = report.findings.length ? "pill halt" : "pill ok";
  const el = document.getElementById("scanResults");
  if (!report.findings.length) {
    el.innerHTML = '<div class="empty" style="color:var(--emerald)">Zero exposed secrets detected.</div>';
    return;
  }
  el.innerHTML = '<table><thead><tr><th>Severity</th><th>Provider</th><th>Location</th><th>Masked Match</th><th>Entropy</th></tr></thead><tbody>' +
    report.findings.map(f => '<tr>' +
      '<td><span class="pill ' + (f.severity === "critical" ? "halt" : "warn") + '">' + esc(f.severity) + '</span></td>' +
      '<td>' + esc(f.provider) + '</td>' +
      '<td><code>' + esc(f.file) + ':' + f.line + '</code></td>' +
      '<td><code>' + esc(f.maskedMatch) + '</code></td>' +
      '<td><code>' + f.entropy + '</code></td>' +
    '</tr>').join("") + '</tbody></table>';
}

async function verifyAuditChain() {
  const res = await api("/api/audit/verify");
  toast(res.valid ? ("Audit chain verified (" + res.count + " entries intact)") : ("TAMPERING DETECTED at line " + res.brokenAtLine));
  refreshAll();
}

async function syncClient(id) {
  const res = await api("/api/sync", { method: "POST", body: JSON.stringify({ clientId: id, migratePlaintext: true }) });
  toast("Synced " + res.client + " (" + res.migratedSecrets.length + " migrated)");
  refreshAll();
}

async function previewBridgeTemplate() {
  const name = document.getElementById("bridgeTemplate").value;
  const res = await api("/api/bridge/template?name=" + encodeURIComponent(name));
  document.getElementById("bridgeJson").value = JSON.stringify(res, null, 2);
}

async function boot() {
  applyProviderDefaults();
  if (!SESSION_TOKEN) {
    document.getElementById("lockScreen").style.display = "block";
    return;
  }
  try {
    await refreshAll();
    document.getElementById("lockScreen").style.display = "none";
    document.getElementById("app").style.display = "block";
    setInterval(refreshAll, 5000);
  } catch {
    // lock screen shown
  }
}
boot();
</script>
</body>
</html>`;
}
