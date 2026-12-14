"""Human-Friendly Web Mission Console for MinionQuorum (Cortensor Hackathon #5)."""
from __future__ import annotations

import json
import logging
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

import openminion

from . import __version__
from .agent import run_quorum_audit
from .sdk_probes import run_all_sdk_probes

_PROBES_CACHE: dict[str, Any] | None = None

_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>MinionQuorum — Cortensor PoI Quorum &amp; OpenMinion 0.1.26 Auditor</title>
<style>
  :root {
    --bg:#060A14; --panel:#0F172A; --card:#131E35; --border:#1E293B;
    --text:#F8FAFC; --muted:#94A3B8; --green:#10B981; --amber:#F59E0B;
    --red:#F43F5E; --cyan:#22D3EE; --violet:#8B5CF6;
  }
  * { box-sizing:border-box; }
  body {
    margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,sans-serif;
    background:radial-gradient(circle at 12% 8%, rgba(139,92,246,.16), transparent 36%),
               radial-gradient(circle at 88% 10%, rgba(16,185,129,.12), transparent 36%), var(--bg);
    color:var(--text); line-height:1.5;
  }
  .wrap { max-width:1120px; margin:0 auto; padding:24px 20px 56px; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:18px; }
  .brand h1 { margin:0; font-size:26px; font-weight:800; letter-spacing:-0.02em; }
  .brand p { margin:2px 0 0; font-size:13px; color:var(--muted); }
  .pill { display:inline-flex; align-items:center; gap:6px; padding:6px 12px; border-radius:999px; font-size:12px; font-weight:700; border:1px solid var(--border); background:var(--panel); color:var(--cyan); }
  .tabs { display:flex; gap:8px; margin-bottom:16px; border-bottom:1px solid var(--border); padding-bottom:10px; }
  .tab { background:transparent; color:var(--muted); border:1px solid transparent; padding:8px 14px; border-radius:10px; font-weight:700; font-size:13px; cursor:pointer; }
  .tab.active { background:rgba(34,211,238,.12); color:var(--cyan); border-color:rgba(34,211,238,.35); }
  .quickbar { display:flex; flex-wrap:wrap; gap:10px; align-items:center; background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:12px 14px; margin-bottom:16px; }
  .quickbar span { font-size:12px; color:var(--muted); font-weight:600; }
  .btn { border:none; border-radius:10px; padding:9px 14px; font-weight:700; font-size:13px; cursor:pointer; transition:.15s; }
  .btn-g { background:rgba(16,185,129,.18); color:#34D399; border:1px solid rgba(16,185,129,.45); }
  .btn-a { background:rgba(245,158,11,.18); color:#FBBF24; border:1px solid rgba(245,158,11,.45); }
  .btn-r { background:rgba(244,63,94,.18); color:#FB7185; border:1px solid rgba(244,63,94,.45); }
  .btn-p { background:linear-gradient(135deg, var(--cyan), var(--violet)); color:#050B16; }
  .btn:hover { transform:translateY(-1px); opacity:.95; }
  .verdict { border-radius:16px; padding:16px 18px; margin-bottom:16px; border:1px solid var(--border); background:var(--card); }
  .verdict.ok { border-color:rgba(16,185,129,.55); background:rgba(16,185,129,.09); }
  .verdict.warn { border-color:rgba(245,158,11,.55); background:rgba(245,158,11,.09); }
  .verdict.bad { border-color:rgba(244,63,94,.55); background:rgba(244,63,94,.10); }
  .verdict h2 { margin:0 0 4px; font-size:18px; }
  .verdict p { margin:0; font-size:13.5px; color:#E2E8F0; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:12px; margin-bottom:16px; }
  .kpi { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:14px 16px; }
  .kpi .lbl { font-size:11.5px; color:var(--muted); text-transform:uppercase; font-weight:700; letter-spacing:.03em; }
  .kpi .val { font-size:24px; font-weight:800; margin-top:4px; }
  .kpi .sub { font-size:12px; color:var(--muted); margin-top:2px; }
  .grid2 { display:grid; grid-template-columns:repeat(auto-fit, minmax(340px, 1fr)); gap:14px; margin-bottom:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:16px; }
  .card h3 { margin:0 0 10px; font-size:15px; color:var(--text); }
  table { width:100%; border-collapse:collapse; font-size:12.5px; }
  th, td { text-align:left; padding:8px 6px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-size:11px; text-transform:uppercase; }
  .tag { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }
  .tag-ok { background:rgba(16,185,129,.18); color:#34D399; }
  .tag-warn { background:rgba(245,158,11,.18); color:#FBBF24; }
  .tag-bad { background:rgba(244,63,94,.18); color:#FB7185; }
  details { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:12px 16px; margin-top:12px; }
  summary { cursor:pointer; font-weight:700; font-size:13px; color:var(--cyan); }
  pre { background:#050811; padding:12px; border-radius:10px; overflow:auto; font-size:11.5px; color:#CBD5E1; max-height:280px; }
  .hidden { display:none; }
  footer { margin-top:26px; padding-top:14px; border-top:1px solid var(--border); display:flex; justify-content:space-between; flex-wrap:wrap; font-size:12px; color:var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>MinionQuorum</h1>
      <p>Byzantine Proof-of-Inference (PoI) Quorum Verifier &amp; Policy-Gated Auditor on OpenMinion 0.1.26</p>
    </div>
    <div class="pill">● OpenMinion v0.1.26 · Cortensor PoI BFT Ready</div>
  </header>

  <div class="tabs">
    <button class="tab active" id="tab-audit" onclick="showTab('audit')">1. Quorum &amp; Policy Audit</button>
    <button class="tab" id="tab-probes" onclick="showTab('probes')">2. OpenMinion 0.1.26 SDK Findings</button>
  </div>

  <section id="view-audit">
    <div class="quickbar">
      <span>Try 1-Click Scenario:</span>
      <button class="btn btn-g" onclick="runAudit('healthy_3', true)">🟢 3/3 Healthy Quorum (Approve Write)</button>
      <button class="btn btn-a" onclick="runAudit('byzantine_1', false)">🟡 2/3 Byzantine Isolated (Deny Write)</button>
      <button class="btn btn-a" onclick="runAudit('byzantine_1', true)">🛡️ 2/3 Byzantine Isolated (Approve Write)</button>
      <button class="btn btn-r" onclick="runAudit('split_fail', true)">🔴 Split Drift — Auto-Block Write</button>
    </div>

    <div id="verdictBox" class="verdict warn">
      <h2 id="vTitle">Loading live OpenMinion 0.1.26 audit...</h2>
      <p id="vSub">Running 3-Miner Cortensor PoI consensus + ActionPolicy write gate verification.</p>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="lbl">PoI Quorum Confidence</div><div class="val" id="kConf">--</div><div class="sub" id="kRatio">Agreement ratio &amp; D_JS</div></div>
      <div class="kpi"><div class="lbl">Byzantine Outlier</div><div class="val" id="kOutlier">--</div><div class="sub" id="kSha">PoI SHA-256 Receipt</div></div>
      <div class="kpi"><div class="lbl">OpenMinion Policy Gate</div><div class="val" id="kPolicy">--</div><div class="sub" id="kThread">SQLite Thread Continuity</div></div>
    </div>

    <div class="grid2">
      <div class="card">
        <h3>3-Miner Cortensor PoI Consensus Cluster</h3>
        <table>
          <thead><tr><th>Miner Node</th><th>Verdict</th><th>Cosine Sim</th><th>Status</th></tr></thead>
          <tbody id="minerRows"></tbody>
        </table>
      </div>
      <div class="card">
        <h3>Workspace Hygiene Scan (READ_ONLY Tool)</h3>
        <table>
          <thead><tr><th>Severity</th><th>Hazard Code</th><th>Detail</th></tr></thead>
          <tbody id="hazardRows"></tbody>
        </table>
      </div>
    </div>

    <details>
      <summary>🔬 View Pro Math (Jensen-Shannon Divergence, Pairwise Cosine Matrix) &amp; OpenMinion 0.1.26 Trace</summary>
      <pre id="rawTrace">Waiting for run...</pre>
    </details>
  </section>

  <section id="view-probes" class="hidden">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <h3 style="margin:0;">Empirical OpenMinion 0.1.26 Building-Block Diagnostic Probes</h3>
        <button class="btn btn-p" onclick="loadProbes(true)">Re-Run Live SDK Probes</button>
      </div>
      <table>
        <thead><tr><th>Probe</th><th>Building Block</th><th>Status</th><th>Empirical Observation &amp; Actionable Feedback</th></tr></thead>
        <tbody id="probeRows"><tr><td colspan="4" style="color:#94A3B8">Click tab or Re-Run to load live probes...</td></tr></tbody>
      </table>
    </div>
  </section>

  <footer>
    <span>Built for <strong>Cortensor Hackathon #5</strong> · Powered by <code>openminion==0.1.26</code></span>
    <span>MinionQuorum v__VER__ · 100% Local-First Reproducible Demo</span>
  </footer>
</div>

<script>
function showTab(name) {
  document.getElementById('view-audit').classList.toggle('hidden', name !== 'audit');
  document.getElementById('view-probes').classList.toggle('hidden', name !== 'probes');
  document.getElementById('tab-audit').classList.toggle('active', name === 'audit');
  document.getElementById('tab-probes').classList.toggle('active', name === 'probes');
  if (name === 'probes') loadProbes(false);
}

async function runAudit(mode, approveWrites) {
  const vb = document.getElementById('verdictBox');
  vb.className = 'verdict warn';
  document.getElementById('vTitle').textContent = 'Running real OpenMinion 0.1.26 Agent + 3-Miner PoI Quorum...';
  document.getElementById('vSub').textContent = 'Executing READ_ONLY scan, PoI Jensen-Shannon verification, and WRITE_SAFE ActionPolicy gate...';
  const resp = await fetch('/api/quorum-run', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({mode, approve_writes: approveWrites})
  });
  const d = await resp.json();
  const q = d.quorum;
  if (q.quorum_reached && d.attestation_written) {
    vb.className = 'verdict ok';
    document.getElementById('vTitle').textContent = '🟢 QUORUM VERIFIED & WRITE APPROVED — Signed Attestation Persisted';
  } else if (q.quorum_reached && !d.attestation_written) {
    vb.className = 'verdict warn';
    document.getElementById('vTitle').textContent = '🟡 QUORUM REACHED (' + q.quorum_ratio + ') — WRITE_SAFE Blocked by Operator Policy Gate';
  } else {
    vb.className = 'verdict bad';
    document.getElementById('vTitle').textContent = '🔴 BYZANTINE DRIFT DETECTED — Quorum Failed & All Writes Blocked';
  }
  document.getElementById('vSub').textContent = q.plain_summary;
  document.getElementById('kConf').textContent = (q.quorum_confidence * 100).toFixed(1) + '%';
  document.getElementById('kRatio').textContent = 'Quorum ' + q.quorum_ratio + ' · D_JS = ' + q.js_divergence;
  document.getElementById('kOutlier').textContent = q.outlier_miner || 'None (Clean)';
  document.getElementById('kSha').textContent = 'PoI SHA-256: ' + q.poi_sha256.slice(0, 16) + '...';
  const dec = (d.approval_events && d.approval_events[0]) ? d.approval_events[0].decision : (d.attestation_written ? 'APPROVED' : 'DENIED');
  document.getElementById('kPolicy').textContent = dec + (d.attestation_written ? ' (Saved)' : ' (0 Writes)');
  const rc = d.resume_continuity || {};
  document.getElementById('kThread').textContent = rc.tested
    ? ('resume=True preserved thread: ' + (rc.resume_preserved_thread ? 'YES' : 'NO'))
    : ('OpenMinion run_state: ' + d.run_state);

  document.getElementById('minerRows').innerHTML = q.miners.map(m => {
    const isOut = q.outlier_miner === m.miner_id || m.byzantine;
    const badge = isOut ? '<span class="tag tag-bad">BYZANTINE ISOLATED</span>' : '<span class="tag tag-ok">HONEST QUORUM</span>';
    return `<tr><td><strong>${m.miner_id}</strong><br><span style="color:#94A3B8;font-size:11px">${m.model} · ${m.latency_ms}ms</span></td><td>${m.verdict}</td><td>${m.agreement_score}</td><td>${badge}</td></tr>`;
  }).join('');

  const hazards = (d.workspace_scan && d.workspace_scan.findings) || [];
  document.getElementById('hazardRows').innerHTML = hazards.map(h => {
    const cls = h.severity === 'HIGH' ? 'tag-bad' : (h.severity === 'MEDIUM' ? 'tag-warn' : 'tag-ok');
    return `<tr><td><span class="tag ${cls}">${h.severity}</span></td><td><code>${h.code}</code></td><td>${h.detail}</td></tr>`;
  }).join('');

  document.getElementById('rawTrace').textContent = JSON.stringify({
    openminion_version: d.openminion_version,
    run_id: d.run_id,
    thread_id: d.thread_id,
    router_http_turns: d.router_turns,
    approval_events: d.approval_events,
    resume_continuity: d.resume_continuity,
    pairwise_cosine: q.pairwise_cosine,
    js_divergence: q.js_divergence,
    poi_sha256: q.poi_sha256,
    agent_final_text: d.agent_text
  }, null, 2);
}

async function loadProbes(force) {
  const tbody = document.getElementById('probeRows');
  tbody.innerHTML = '<tr><td colspan="4" style="color:#22D3EE">Running live OpenMinion 0.1.26 SDK probes...</td></tr>';
  const resp = await fetch('/api/probes' + (force ? '?refresh=1' : ''));
  const d = await resp.json();
  tbody.innerHTML = d.probes.map(p => {
    const cls = p.status === 'PASS' ? 'tag-ok' : (p.status === 'PASS_WITH_FINDING' ? 'tag-warn' : 'tag-bad');
    return `<tr><td><strong>${p.id}</strong></td><td><code>${p.building_block}</code></td><td><span class="tag ${cls}">${p.status}</span></td><td><div>${p.observation}</div><div style="color:#FBBF24;margin-top:3px;font-size:12px;">💡 ${p.finding}</div></td></tr>`;
  }).join('');
}

window.addEventListener('DOMContentLoaded', () => runAudit('byzantine_1', false));
</script>
</body>
</html>
""".replace("__VER__", __version__)


def create_web_server(host: str = "127.0.0.1", port: int = 8799, fixture_path: str = "fixtures/sample_cortensor_app") -> ThreadingHTTPServer:
    for name in ("openminion", "httpx", "httpcore", "alembic"):
        logging.getLogger(name).setLevel(logging.ERROR)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
            pass

        def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            global _PROBES_CACHE
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                raw = _HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/health":
                self._send_json({
                    "ok": True,
                    "service": "minionquorum",
                    "version": __version__,
                    "openminion_version": openminion.__version__,
                })
                return
            if parsed.path == "/api/probes":
                if _PROBES_CACHE is None or "refresh=1" in (parsed.query or ""):
                    _PROBES_CACHE = run_all_sdk_probes(fixture_path)
                self._send_json(_PROBES_CACHE)
                return
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if parsed.path == "/api/quorum-run":
                mode = str(body.get("mode") or "byzantine_1")
                approve = bool(body.get("approve_writes", False))
                target = str(body.get("target") or fixture_path)
                res = run_quorum_audit(
                    target,
                    mode=mode,
                    approve_writes=approve,
                    request_write=True,
                    test_resume=True,
                )
                self._send_json(res)
                return
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    return ThreadingHTTPServer((host, port), Handler)


def serve_forever(host: str | None = None, port: int | None = None) -> None:
    h = host or os.getenv("HOST", "0.0.0.0")
    p = int(port or os.getenv("PORT", "8799"))
    srv = create_web_server(h, p)
    print(f"MinionQuorum v{__version__} listening on http://{h}:{p}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
