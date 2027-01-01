/**
 * Returns the self-contained, zero-CDN HTML/CSS/JS dashboard for Keyweir.
 * Uses strictly nonce-protected `<style>` and `<script>` tags with zero inline
 * event handlers (`on*`) and zero inline `style` attributes so CSP requires
 * no `'unsafe-inline'` directive (L-2).
 */
export function renderDashboardHtml(nonce = ""): string {
  const safeNonce = nonce.replace(/[^A-Za-z0-9+/=_-]/g, "");
  const nonceAttr = safeNonce ? ` nonce="${safeNonce}"` : "";

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Keyweir — Local AI Key Vault &amp; Scoped Proxy</title>
<style${nonceAttr}>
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
  button, input, select, textarea { font-family: inherit; font-size: 13px; color: var(--text); }
  .hidden { display: none !important; }
  .w-full { width: 100%; }
  .mb-10 { margin-bottom: 10px; }
  .mb-16 { margin-bottom: 16px; }
  .mt-8 { margin-top: 8px; }
  .mt-12 { margin-top: 12px; }
  .my-12 { margin: 12px 0; }
  .mt-0 { margin-top: 0; }
  .muted { color: var(--muted); }
  .muted-sm { color: var(--muted); font-size: 12px; }
  .muted-xs { color: var(--muted); font-size: 11px; }
  .label-inline-hdr { font-size: 12px; color: var(--muted); font-weight: 600; }
  .emerald { color: var(--emerald); }
  .rose { color: var(--rose); }
  .rose-soft { font-size: 11px; color: #fda4af; }
  .flex-row { display: flex; gap: 8px; align-items: center; }
  .flex-wrap { display: flex; gap: 8px; flex-wrap: wrap; }
  .check-align { justify-content: flex-end; flex-direction: row; align-items: center; gap: 8px; padding-bottom: 8px; }
  .chart-area { min-height: 110px; }
  .svg-chart { width: 100%; height: 110px; }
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
  .tabs { display: flex; gap: 6px; margin: 18px 0; overflow-x: auto; padding-bottom: 4px; }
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
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 13px; padding: 18px; }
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
  progress.budget-bar {
    width: 100%; height: 6px; border: none; border-radius: 999px;
    background: #1a2330; display: block; margin-top: 5px; accent-color: var(--emerald);
  }
  progress.budget-bar::-webkit-progress-bar { background: #1a2330; border-radius: 999px; }
  progress.budget-bar::-webkit-progress-value { background: linear-gradient(90deg, var(--emerald), var(--cyan)); border-radius: 999px; }
  .toast {
    position: fixed; bottom: 20px; right: 20px; padding: 11px 16px;
    background: #131c28; border: 1px solid var(--border-strong); border-radius: 10px;
    font-size: 13px; box-shadow: 0 12px 30px rgba(0,0,0,.45);
    opacity: 0; pointer-events: none; transition: opacity .2s ease; z-index: 99;
  }
  .toast.show { opacity: 1; }
  .modal-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,.65); display: flex; align-items: center; justify-content: center; z-index: 120; }
  .modal-card { width: 100%; max-width: 420px; background: var(--surface); border: 1px solid var(--border-strong); border-radius: 14px; padding: 22px; }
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
<div id="lockScreen" class="lock-screen hidden">
  <h2>Session Token Required</h2>
  <p class="muted">Open the full URL printed by <code>keyweir ui</code> (including <code>#token=...</code>) or paste your session token below.</p>
  <input id="manualToken" type="password" placeholder="Paste session token..." class="w-full my-12" />
  <button id="unlockBtn" class="btn btn-primary w-full" type="button">Unlock Dashboard</button>
</div>

<div id="app" class="shell hidden">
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
        <div class="brand-sub" id="proxyBadge">local key vault &amp; scoped proxy</div>
      </div>
    </div>
    <div class="top-actions">
      <span id="statusPill" class="pill ok"><span class="dot"></span>PROTECTED</span>
      <button id="refreshBtn" class="btn btn-sm" type="button">Refresh</button>
      <button id="killBtn" class="btn btn-danger btn-sm" type="button">Emergency Halt</button>
    </div>
  </header>

  <nav class="tabs" role="tablist">
    <button class="tab active" data-tab="overview" type="button">Overview</button>
    <button class="tab" data-tab="vault" type="button">Vault</button>
    <button class="tab" data-tab="grants" type="button">Grants</button>
    <button class="tab" data-tab="traces" type="button">Live Traces</button>
    <button class="tab" data-tab="scanner" type="button">Leak Scanner</button>
    <button class="tab" data-tab="sync" type="button">MCP Sync &amp; Bridges</button>
  </nav>

  <!-- OVERVIEW -->
  <section id="tab-overview" class="panel active">
    <div class="grid-4 mb-16">
      <div class="card"><div class="card-title">Vault Secrets</div><div class="kpi" id="kpiSecrets">0</div><div class="kpi-sub">AES-256-GCM encrypted at rest</div></div>
      <div class="card"><div class="card-title">Active Grants</div><div class="kpi" id="kpiGrants">0</div><div class="kpi-sub">SHA-256 hashed agent tokens</div></div>
      <div class="card"><div class="card-title">Estimated Spend</div><div class="kpi" id="kpiSpend">$0.00</div><div class="kpi-sub" id="kpiRequests">0 proxied requests</div></div>
      <div class="card"><div class="card-title">Threats Stopped</div><div class="kpi emerald" id="kpiStopped">0</div><div class="kpi-sub" id="kpiAudit">Audit chain: verifying…</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="section-head"><h2>Drop-In Scoped Proxy</h2><span class="pill info" id="proxyUrlPill">loopback</span></div>
        <p class="muted mt-0">Point any AI SDK or agent at Keyweir using a scoped grant token (<code>kw_ag_...</code>). Real API keys are injected by the proxy and responses are scrubbed for accidental leaks (not deliberate exfiltration).</p>
        <div class="code-box" id="proxySnippet">OPENAI_BASE_URL=http://127.0.0.1:4747/v1/proxy/openai/v1
OPENAI_API_KEY=kw_ag_YOUR_SCOPED_GRANT</div>
        <div class="mt-12 flex-wrap">
          <button id="copySnippetBtn" class="btn btn-sm" type="button">Copy Env Snippet</button>
          <button id="verifyAuditOverviewBtn" class="btn btn-sm" type="button">Verify Audit Chain</button>
        </div>
      </div>
      <div class="card">
        <div class="section-head"><h2>Recent Activity</h2><span class="pill info">HMAC chained</span></div>
        <div id="activityBars" class="chart-area"></div>
      </div>
    </div>
  </section>

  <!-- VAULT -->
  <section id="tab-vault" class="panel">
    <div class="card mb-16">
      <div class="section-head"><h2>Add or Rotate Secret</h2><span class="pill ok">Never returned plaintext</span></div>
      <div class="form-grid">
        <label>Handle Name <input id="secName" placeholder="e.g. openai, github, meshy" /></label>
        <label>Provider
          <select id="secProvider">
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
      <button id="addSecretBtn" class="btn btn-primary" type="button">Seal Into Vault</button>
    </div>
    <div class="card">
      <div class="section-head"><h2>Encrypted Handles</h2></div>
      <div id="secretsTable"></div>
    </div>
  </section>

  <!-- GRANTS -->
  <section id="tab-grants" class="panel">
    <div class="card mb-16">
      <div class="section-head"><h2>Mint Scoped Agent Grant</h2></div>
      <div class="form-grid">
        <label>Agent / Grant Name <input id="grName" placeholder="e.g. claude-code, godot-bot" /></label>
        <label>Allowed Hosts (optional) <input id="grHosts" placeholder="auto from selected secrets" /></label>
        <label>Rate Limit (req/min, blank=unlimited) <input id="grRpm" type="number" value="60" min="0" /></label>
        <label>Budget Cap (USD, blank=unlimited) <input id="grBudget" type="number" step="0.1" value="5" min="0" /></label>
        <label>TTL Hours (blank=no expiry) <input id="grTtlHours" type="number" value="24" min="0" /></label>
      </div>
      <div class="label-inline-hdr">Allowed Secret Handles</div>
      <div id="grSecretChecks" class="checkbox-row"></div>
      <button id="createGrantBtn" class="btn btn-primary" type="button">Create Grant Token</button>
      <div id="grantTokenBox" class="token-reveal hidden"></div>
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
        <div class="flex-row">
          <select id="traceFilter">
            <option value="all">All events</option>
            <option value="blocked">Blocked only</option>
            <option value="scrubbed">Scrubbed only</option>
            <option value="proxy">Proxy traffic</option>
            <option value="mcp">MCP / Bridge</option>
          </select>
          <button id="verifyAuditTracesBtn" class="btn btn-sm" type="button">Verify HMAC Chain</button>
        </div>
      </div>
      <div id="tracesTable"></div>
    </div>
  </section>

  <!-- LEAK SCANNER -->
  <section id="tab-scanner" class="panel">
    <div class="card mb-16">
      <div class="section-head"><h2>Secret Leak Scanner</h2></div>
      <div class="form-grid">
        <label>Workspace Path <input id="scanPath" value="." placeholder="Folder path to scan" /></label>
        <label class="check-align">
          <input id="scanAiConfigs" type="checkbox" checked /> Include AI Editor Configs (Claude, Cursor, Gemini…)
        </label>
      </div>
      <button id="runScanBtn" class="btn btn-primary" type="button">Scan for Exposed Keys</button>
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
        <p class="muted mt-0">Generate a schema-validated, zero-shell-injection <code>keyweir.bridge.json</code> MCP manifest for Blender, Godot, REST APIs, or automation scripts.</p>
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
        <div class="flex-wrap mb-10">
          <button id="previewBridgeBtn" class="btn btn-primary btn-sm" type="button">Preview Manifest</button>
          <button id="copyBridgeBtn" class="btn btn-sm" type="button">Copy JSON</button>
        </div>
        <textarea id="bridgeJson" placeholder="Click Preview Manifest to generate a starter bridge..."></textarea>
      </div>
    </div>
  </section>
</div>

<div id="adminPassModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="adminPassTitle">
  <div class="modal-card">
    <h3 id="adminPassTitle" class="mt-0">Confirm Vault Passphrase</h3>
    <p id="adminPassDesc" class="muted-sm">Enter your master passphrase to authorize this action. It is never stored in the browser.</p>
    <input id="adminPassInput" type="password" placeholder="Master passphrase" class="w-full my-12" autocomplete="off" />
    <div class="flex-row">
      <button id="adminPassConfirmBtn" class="btn btn-primary" type="button">Authorize</button>
      <button id="adminPassCancelBtn" class="btn" type="button">Cancel</button>
    </div>
  </div>
</div>
<div id="toast" class="toast"></div>

<script${nonceAttr}>
const hashParams = new URLSearchParams(location.hash.slice(1));
let SESSION_TOKEN = hashParams.get("token") || sessionStorage.getItem("kw_token") || "";
if (hashParams.get("token")) {
  sessionStorage.setItem("kw_token", SESSION_TOKEN);
  history.replaceState(null, "", location.pathname);
}

let state = { secrets: [], grants: [], events: [], settings: {}, clients: [], proxyUrl: "" };
let eventsBound = false;
let pollTimer = null;
let lastMintedGrantToken = "";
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
function showEl(el) { el.classList.remove("hidden"); }
function hideEl(el) { el.classList.add("hidden"); }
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
    hideEl(document.getElementById("app"));
    showEl(document.getElementById("lockScreen"));
    throw new Error("Unauthorized");
  }
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function saveManualToken() {
  SESSION_TOKEN = document.getElementById("manualToken").value.trim();
  sessionStorage.setItem("kw_token", SESSION_TOKEN);
  startAuthenticatedUi();
}

function bindStaticEvents() {
  if (eventsBound) return;
  eventsBound = true;
  document.getElementById("unlockBtn").addEventListener("click", saveManualToken);
  document.getElementById("refreshBtn").addEventListener("click", refreshAll);
  document.getElementById("killBtn").addEventListener("click", toggleKillSwitch);
  document.getElementById("copySnippetBtn").addEventListener("click", () => {
    copyText(document.getElementById("proxySnippet").textContent);
  });
  document.getElementById("verifyAuditOverviewBtn").addEventListener("click", verifyAuditChain);
  document.getElementById("verifyAuditTracesBtn").addEventListener("click", verifyAuditChain);
  document.getElementById("secProvider").addEventListener("change", applyProviderDefaults);
  document.getElementById("addSecretBtn").addEventListener("click", addSecret);
  document.getElementById("createGrantBtn").addEventListener("click", createGrant);
  document.getElementById("traceFilter").addEventListener("change", renderTraces);
  document.getElementById("runScanBtn").addEventListener("click", runLeakScan);
  document.getElementById("previewBridgeBtn").addEventListener("click", previewBridgeTemplate);
  document.getElementById("copyBridgeBtn").addEventListener("click", () => {
    copyText(document.getElementById("bridgeJson").value);
  });

  document.querySelectorAll(".tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    });
  });

  // Delegated click handler for all dynamically rendered buttons (zero inline handlers).
  document.addEventListener("click", (ev) => {
    const target = ev.target instanceof Element ? ev.target.closest("button[data-action]") : null;
    if (!target) return;
    const action = target.getAttribute("data-action");
    const val = target.getAttribute("data-value") || "";
    if (action === "copy") copyText(val);
    else if (action === "copy-minted-token") copyText(lastMintedGrantToken);
    else if (action === "delete-secret") deleteSecret(val);
    else if (action === "revoke-grant") revokeGrant(val);
    else if (action === "delete-grant") deleteGrant(val);
    else if (action === "sync-client") syncClient(val);
  });
}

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
  const buckets = Array.from({ length: 12 }, () => ({ ok: 0, block: 0 }));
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
  el.innerHTML = '<svg viewBox="0 0 430 105" class="svg-chart">' +
    '<line x1="8" y1="91" x2="422" y2="91" stroke="#1e2836" stroke-width="1"/>' +
    bars + '</svg><div class="muted-xs">Last 60 min (5-min buckets) • <span class="emerald">allowed</span> / <span class="rose">blocked</span></div>';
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
        '<td><button class="btn btn-sm" type="button" data-action="copy" data-value="kwref://' + esc(s.name) + '">Copy Ref</button> ' +
        '<button class="btn btn-danger btn-sm" type="button" data-action="delete-secret" data-value="' + esc(s.name) + '">Delete</button></td>' +
      '</tr>').join("") + '</tbody></table>';
  }
  const checks = document.getElementById("grSecretChecks");
  if (!state.secrets.length) {
    checks.innerHTML = '<span class="muted-sm">Add a secret in the Vault tab first.</span>';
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
      const isUnlim = Boolean(g.unlimitedBudget);
      const pct = !isUnlim && g.maxBudgetUsd > 0 ? Math.min(100, Math.round((g.spendUsd / g.maxBudgetUsd) * 100)) : (!isUnlim && g.maxBudgetUsd === 0 ? 100 : 0);
      return '<tr>' +
        '<td><strong>' + esc(g.name) + '</strong><div class="muted-xs">' + esc((g.allowedHosts || []).join(", ")) + '</div></td>' +
        '<td><code>' + esc(g.tokenHint) + '</code></td>' +
        '<td><code>' + esc((g.allowedSecrets || []).join(", ")) + '</code></td>' +
        '<td><span class="mono">' + g.requestsUsed + ' req • $' + Number(g.spendUsd || 0).toFixed(4) + (isUnlim ? ' / unlimited' : (' / $' + g.maxBudgetUsd)) + '</span>' +
        (!isUnlim ? '<progress class="budget-bar" max="100" value="' + pct + '"></progress>' : '') + '</td>' +
        '<td>' + (g.revoked ? '<span class="pill halt">REVOKED</span>' : '<span class="pill ok">ACTIVE</span>') + '</td>' +
        '<td>' + (!g.revoked ? '<button class="btn btn-danger btn-sm" type="button" data-action="revoke-grant" data-value="' + esc(g.id) + '">Revoke</button>' : '<button class="btn btn-sm" type="button" data-action="delete-grant" data-value="' + esc(g.id) + '">Delete</button>') + '</td>' +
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
        '<td>' + esc(e.grantName || "—") + '<div class="mono muted">' + esc(e.secretName || "") + '</div></td>' +
        '<td><code>' + esc((e.method ? e.method + " " : "") + (e.host || "") + (e.path || e.detail || "")) + '</code>' +
        (e.blockedReason ? '<div class="rose-soft">' + esc(e.blockedReason) + '</div>' : '') + '</td>' +
        '<td><code>' + esc(e.statusCode ?? "—") + '</code>' + (e.latencyMs ? ' <span class="muted-xs">' + e.latencyMs + 'ms</span>' : '') + '</td>' +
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
      '<td><strong>' + esc(c.label) + '</strong><div class="mono muted-xs">' + esc(c.configPath) + '</div></td>' +
      '<td>' + (c.hasKeyweir ? '<span class="pill ok">SYNCED</span>' : c.exists ? '<span class="pill warn">FOUND</span>' : '<span class="pill">NOT FOUND</span>') + '</td>' +
      '<td>' + (c.plaintextKeyCount > 0 ? '<span class="pill halt">' + c.plaintextKeyCount + ' keys</span>' : '<span class="pill ok">0</span>') + '</td>' +
      '<td><button class="btn btn-sm" type="button" data-action="sync-client" data-value="' + esc(c.id) + '">Sync</button></td>' +
    '</tr>').join("") + '</tbody></table>';
}

function askAdminPassphrase(actionLabel) {
  return new Promise((resolve) => {
    const modal = document.getElementById("adminPassModal");
    const desc = document.getElementById("adminPassDesc");
    const input = document.getElementById("adminPassInput");
    const okBtn = document.getElementById("adminPassConfirmBtn");
    const cancelBtn = document.getElementById("adminPassCancelBtn");
    desc.textContent = "Enter your master passphrase to " + actionLabel + ". It is sent once and never stored.";
    input.value = "";
    showEl(modal);
    input.focus();
    const finish = (val) => {
      okBtn.removeEventListener("click", handleOk);
      cancelBtn.removeEventListener("click", handleCancel);
      input.removeEventListener("keydown", handleKey);
      input.value = "";
      hideEl(modal);
      resolve(val);
    };
    const handleOk = () => finish(input.value || null);
    const handleCancel = () => finish(null);
    const handleKey = (ev) => {
      if (ev.key === "Enter") handleOk();
      else if (ev.key === "Escape") handleCancel();
    };
    okBtn.addEventListener("click", handleOk);
    cancelBtn.addEventListener("click", handleCancel);
    input.addEventListener("keydown", handleKey);
  });
}

async function toggleKillSwitch() {
  const next = !state.settings?.killSwitch;
  let adminPassphrase;
  if (!next) {
    adminPassphrase = await askAdminPassphrase("resume traffic after halt");
    if (!adminPassphrase) return;
  }
  await api("/api/kill-switch", { method: "POST", body: JSON.stringify({ enabled: next, ...(adminPassphrase ? { adminPassphrase } : {}) }) });
  toast(next ? "Emergency halt activated" : "Proxy traffic resumed");
  refreshAll();
}

async function addSecret() {
  const name = document.getElementById("secName").value.trim();
  const value = document.getElementById("secValue").value;
  const provider = document.getElementById("secProvider").value;
  const allowedHosts = document.getElementById("secHosts").value.split(",").map(s => s.trim()).filter(Boolean);
  if (!name || !value) return toast("Handle name and secret value are required.");
  const adminPassphrase = await askAdminPassphrase("add or overwrite kwref://" + name);
  if (!adminPassphrase) return;
  await api("/api/secrets", { method: "POST", body: JSON.stringify({ name, value, provider, allowedHosts, adminPassphrase }) });
  document.getElementById("secValue").value = "";
  toast("Encrypted & sealed kwref://" + name);
  refreshAll();
}

async function deleteSecret(name) {
  const adminPassphrase = await askAdminPassphrase("remove kwref://" + name);
  if (!adminPassphrase) return;
  await api("/api/secrets/" + encodeURIComponent(name), { method: "DELETE", headers: { "x-keyweir-admin-passphrase": adminPassphrase } });
  toast("Deleted " + name);
  refreshAll();
}

async function createGrant() {
  const name = document.getElementById("grName").value.trim();
  const allowedSecrets = [...document.querySelectorAll(".gr-sec-cb:checked")].map(c => c.value);
  const allowedHosts = document.getElementById("grHosts").value.split(",").map(s => s.trim()).filter(Boolean);
  const rpmRaw = document.getElementById("grRpm").value.trim();
  const budgetRaw = document.getElementById("grBudget").value.trim();
  const ttlRaw = document.getElementById("grTtlHours").value.trim();
  const maxRequestsPerMinute = rpmRaw === "" ? 60 : Number(rpmRaw);
  const maxBudgetUsd = budgetRaw === "" ? 5 : Number(budgetRaw);
  const ttlSeconds = ttlRaw === "" ? 24 * 3600 : Number(ttlRaw) * 3600;
  if (!name || !allowedSecrets.length) return toast("Enter a name and select at least one secret.");
  const adminPassphrase = await askAdminPassphrase("create grant " + name);
  if (!adminPassphrase) return;
  const res = await api("/api/grants", {
    method: "POST",
    body: JSON.stringify({ name, allowedSecrets, allowedHosts, maxRequestsPerMinute, maxBudgetUsd, ttlSeconds, adminPassphrase })
  });
  lastMintedGrantToken = res.rawToken || "";
  const box = document.getElementById("grantTokenBox");
  showEl(box);
  box.innerHTML = '<strong>Copy this scoped grant token now (shown once only):</strong>' +
    '<div class="code-box mt-8">' + esc(res.rawToken) + '</div>' +
    '<button class="btn btn-primary btn-sm mt-8" type="button" data-action="copy-minted-token">Copy Token</button>';
  toast("Grant minted for " + name);
  refreshAll();
}

async function revokeGrant(id) {
  await api("/api/grants/" + encodeURIComponent(id) + "/revoke", { method: "POST" });
  toast("Grant revoked immediately");
  refreshAll();
}

async function deleteGrant(id) {
  const adminPassphrase = await askAdminPassphrase("delete grant " + id);
  if (!adminPassphrase) return;
  await api("/api/grants/" + encodeURIComponent(id), { method: "DELETE", headers: { "x-keyweir-admin-passphrase": adminPassphrase } });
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
    el.innerHTML = '<div class="empty emerald">Zero exposed secrets detected.</div>';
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
  const preview = await api("/api/sync", { method: "POST", body: JSON.stringify({ clientId: id, migratePlaintext: true, dryRun: true }) });
  const msg = "Sync " + preview.client + "?\\nThis will register Keyweir MCP and migrate " + preview.migratedSecrets.length + " plaintext key(s) into the encrypted vault (encrypted backup saved).";
  if (!confirm(msg)) return;
  const adminPassphrase = await askAdminPassphrase("migrate plaintext keys from " + preview.client);
  if (!adminPassphrase) return;
  const res = await api("/api/sync", { method: "POST", body: JSON.stringify({ clientId: id, migratePlaintext: true, adminPassphrase }) });
  toast("Synced " + res.client + " (" + res.migratedSecrets.length + " migrated)");
  refreshAll();
}

async function previewBridgeTemplate() {
  const name = document.getElementById("bridgeTemplate").value;
  const res = await api("/api/bridge/template?name=" + encodeURIComponent(name));
  document.getElementById("bridgeJson").value = JSON.stringify(res, null, 2);
}

async function startAuthenticatedUi() {
  if (!SESSION_TOKEN) {
    showEl(document.getElementById("lockScreen"));
    return;
  }
  try {
    await refreshAll();
    hideEl(document.getElementById("lockScreen"));
    showEl(document.getElementById("app"));
    if (pollTimer === null) {
      pollTimer = setInterval(refreshAll, 5000);
    }
  } catch {
    // lock screen shown
  }
}

async function boot() {
  bindStaticEvents();
  applyProviderDefaults();
  await startAuthenticatedUi();
}
boot();
</script>
</body>
</html>`;
}
