"""Self-contained embedded local Web Dashboard and JSON REST API (no external CDN deps)."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from agy_monitor.models import ProcessInfo, utc_now_iso
from agy_monitor.storage.sqlite_repo import SQLiteRepository

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>agy CLI Traffic Monitor</title>
<style>
  :root {
    --bg: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #facc15;
    --high: #f97316;
    --crit: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.45;
  }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    padding: 14px 24px; background: #020617; border-bottom: 1px solid var(--border);
  }
  header h1 { margin: 0; font-size: 1.15rem; letter-spacing: .02em; color: var(--accent); }
  .controls { display: flex; gap: 10px; align-items: center; font-size: .88rem; }
  select, button {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 5px 10px; cursor: pointer;
  }
  button:hover { border-color: var(--accent); }
  main { max-width: 1400px; margin: 0 auto; padding: 18px 24px; display: grid; gap: 16px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }
  .kpi-label { font-size: .78rem; color: var(--muted); text-transform: uppercase; letter-spacing: .05em; }
  .kpi-value { font-size: 1.55rem; font-weight: 700; margin-top: 4px; }
  .grid-2 { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
  @media (max-width: 960px) { .grid-2 { grid-template-columns: 1fr; } }
  h2 { margin: 0 0 10px; font-size: .95rem; color: var(--accent); display: flex; justify-content: space-between; }
  table { width: 100%; border-collapse: collapse; font-size: .84rem; }
  th, td { padding: 7px 8px; text-align: left; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: .78rem; text-transform: uppercase; }
  tr:hover td { background: rgba(56, 189, 248, 0.06); }
  .badge {
    display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: .72rem; font-weight: 700;
  }
  .sev-critical { background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--crit); }
  .sev-high { background: rgba(249,115,22,.2); color: #fdba74; border: 1px solid var(--high); }
  .sev-medium { background: rgba(250,204,21,.15); color: #fde047; border: 1px solid var(--warn); }
  .sev-low { background: rgba(56,189,248,.15); color: #7dd3fc; border: 1px solid var(--accent); }
  .role-tag { font-family: monospace; font-size: .78rem; padding: 2px 6px; border-radius: 4px; background: #0f172a; }
  .chart-wrap { width: 100%; height: 180px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .empty { color: var(--muted); font-style: italic; padding: 10px 0; }
  .scroll { max-height: 320px; overflow-y: auto; }
</style>
</head>
<body>
<header>
  <h1>agy CLI Traffic Monitor</h1>
  <div class="controls">
    <label>Window:
      <select id="windowSel">
        <option value="15m">15 min</option>
        <option value="1h" selected>1 hour</option>
        <option value="6h">6 hours</option>
        <option value="24h">24 hours</option>
        <option value="7d">7 days</option>
      </select>
    </label>
    <label>Severity:
      <select id="sevSel">
        <option value="">All</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
    </label>
    <button id="toggleBtn">Pause</button>
    <span id="statusTxt" class="mono" style="color:var(--muted)">Live</span>
  </div>
</header>

<main>
  <section class="kpi-grid">
    <div class="card"><div class="kpi-label">Total Connections</div><div class="kpi-value" id="kConns">0</div></div>
    <div class="card"><div class="kpi-label">Unique Destinations</div><div class="kpi-value" id="kHosts">0</div></div>
    <div class="card"><div class="kpi-label">Bytes Sent (TX)</div><div class="kpi-value" id="kTx">0 B</div></div>
    <div class="card"><div class="kpi-label">Bytes Recv (RX)</div><div class="kpi-value" id="kRx">0 B</div></div>
    <div class="card"><div class="kpi-label">Anomaly Alerts</div><div class="kpi-value" id="kAlerts" style="color:var(--crit)">0</div></div>
  </section>

  <section class="grid-2">
    <div class="card">
      <h2>Traffic Time Series <span id="tsMeta" style="color:var(--muted);font-weight:400"></span></h2>
      <div class="chart-wrap" id="tsChart"></div>
    </div>
    <div class="card">
      <h2>Top Destinations</h2>
      <div class="scroll">
        <table>
          <thead><tr><th>Destination</th><th>Conns</th><th>Bytes</th></tr></thead>
          <tbody id="topDestBody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Anomaly Alerts <span id="alertCount" style="color:var(--muted);font-weight:400"></span></h2>
    <div class="scroll">
      <table>
        <thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Process</th><th>Destination</th><th>Description</th></tr></thead>
        <tbody id="alertsBody"></tbody>
      </table>
    </div>
  </section>

  <section class="grid-2">
    <div class="card">
      <h2>Recent Connections</h2>
      <div class="scroll">
        <table>
          <thead><tr><th>Src</th><th>Process</th><th>Role</th><th>Destination</th><th>Port</th><th>State</th><th>TX / RX</th></tr></thead>
          <tbody id="connsBody"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h2>Tracked Processes</h2>
      <div class="scroll">
        <table>
          <thead><tr><th>PID</th><th>Role</th><th>Name</th></tr></thead>
          <tbody id="procsBody"></tbody>
        </table>
      </div>
    </div>
  </section>
</main>

<script>
let paused = false;
function fmtBytes(n) {
  let v = Number(n || 0);
  const u = ['B','KiB','MiB','GiB'];
  let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? Math.round(v) : v.toFixed(1)) + ' ' + u[i];
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function renderChart(points) {
  const el = document.getElementById('tsChart');
  if (!points || points.length === 0) {
    el.innerHTML = '<div class="empty">No time-series samples in selected window.</div>';
    return;
  }
  const w = 720, h = 170, pad = 26;
  const vals = points.map(p => (p.bytes_sent || 0) + (p.bytes_recv || 0));
  const maxVal = Math.max(1, ...vals);
  const step = points.length > 1 ? (w - pad * 2) / (points.length - 1) : 0;
  const coords = vals.map((v, idx) => {
    const x = pad + idx * step;
    const y = h - pad - (v / maxVal) * (h - pad * 2);
    return [x.toFixed(1), y.toFixed(1)];
  });
  const line = coords.map(c => c.join(',')).join(' ');
  const area = `${pad},${h - pad} ${line} ${(pad + (points.length - 1) * step).toFixed(1)},${h - pad}`;
  el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="100%">
    <line x1="${pad}" y1="${h-pad}" x2="${w-pad}" y2="${h-pad}" stroke="#334155" stroke-width="1"/>
    <polygon points="${area}" fill="rgba(56,189,248,0.18)"/>
    <polyline points="${line}" fill="none" stroke="#38bdf8" stroke-width="2.2"/>
    <text x="${pad}" y="14" fill="#94a3b8" font-size="11">Peak: ${fmtBytes(maxVal)} / bucket</text>
  </svg>`;
}
async function refresh() {
  if (paused) return;
  const win = document.getElementById('windowSel').value;
  const sev = document.getElementById('sevSel').value;
  try {
    const [ov, conns, alerts, ts, procs] = await Promise.all([
      fetch(`/api/overview?since=${encodeURIComponent(win)}`).then(r => r.json()),
      fetch(`/api/connections?since=${encodeURIComponent(win)}&limit=50`).then(r => r.json()),
      fetch(`/api/alerts?since=${encodeURIComponent(win)}&severity=${encodeURIComponent(sev)}&limit=50`).then(r => r.json()),
      fetch(`/api/timeseries?since=${encodeURIComponent(win)}`).then(r => r.json()),
      fetch(`/api/processes`).then(r => r.json()),
    ]);
    const s = ov.summary || {};
    document.getElementById('kConns').textContent = s.total_connections ?? 0;
    document.getElementById('kHosts').textContent = s.unique_destinations ?? 0;
    document.getElementById('kTx').textContent = fmtBytes(s.total_bytes_sent);
    document.getElementById('kRx').textContent = fmtBytes(s.total_bytes_recv);
    document.getElementById('kAlerts').textContent = s.total_alerts ?? 0;
    document.getElementById('tsMeta').textContent = `${(ts.points || []).length} buckets`;
    renderChart(ts.points || []);

    const tdBody = document.getElementById('topDestBody');
    tdBody.innerHTML = (ov.top_destinations || []).map(r =>
      `<tr><td class="mono">${esc(r.destination)}</td><td>${r.connections}</td><td>${fmtBytes(r.total_bytes)}</td></tr>`
    ).join('') || '<tr><td colspan="3" class="empty">No data</td></tr>';

    const alList = alerts.alerts || [];
    document.getElementById('alertCount').textContent = `${alList.length} shown`;
    document.getElementById('alertsBody').innerHTML = alList.map(a =>
      `<tr>
        <td class="mono">${esc((a.timestamp||'').slice(0,19).replace('T',' '))}</td>
        <td><span class="badge sev-${esc(a.severity)}">${esc((a.severity||'').toUpperCase())}</span></td>
        <td class="mono">${esc(a.rule_id)}</td>
        <td>${esc(a.process_name)} <span class="role-tag">${esc(a.process_role)}</span></td>
        <td class="mono">${esc(a.destination)}:${a.remote_port}</td>
        <td>${esc(a.description)}</td>
      </tr>`
    ).join('') || '<tr><td colspan="6" class="empty">No anomalies in window</td></tr>';

    document.getElementById('connsBody').innerHTML = (conns.connections || []).map(c =>
      `<tr>
        <td>${esc(c.source)}</td>
        <td class="mono">${esc(c.process_name)}${c.pid ? '('+c.pid+')' : ''}</td>
        <td><span class="role-tag">${esc(c.process_role)}</span></td>
        <td class="mono">${esc(c.destination)}</td>
        <td>${c.remote_port}</td>
        <td>${esc(c.state)}</td>
        <td class="mono">${fmtBytes(c.bytes_sent)} / ${fmtBytes(c.bytes_recv)}</td>
      </tr>`
    ).join('') || '<tr><td colspan="7" class="empty">No connections recorded</td></tr>';

    document.getElementById('procsBody').innerHTML = (procs.processes || []).map(p =>
      `<tr><td class="mono">${p.pid}</td><td><span class="role-tag">${esc(p.role)}</span></td><td class="mono">${esc(p.name)}</td></tr>`
    ).join('') || '<tr><td colspan="3" class="empty">No active agy processes</td></tr>';

    document.getElementById('statusTxt').textContent = 'Updated ' + new Date().toLocaleTimeString();
  } catch (e) {
    document.getElementById('statusTxt').textContent = 'Error: ' + e.message;
  }
}
document.getElementById('toggleBtn').addEventListener('click', (e) => {
  paused = !paused;
  e.target.textContent = paused ? 'Resume' : 'Pause';
  if (!paused) refresh();
});
document.getElementById('windowSel').addEventListener('change', refresh);
document.getElementById('sevSel').addEventListener('change', refresh);
refresh();
setInterval(refresh, 2500);
</script>
</body>
</html>
"""


class WebDashboardServer:
    """Embedded stdlib ThreadingHTTPServer serving local dashboard & JSON API."""

    def __init__(
        self,
        repo: SQLiteRepository,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        process_provider: Callable[[], list[ProcessInfo]] | None = None,
    ) -> None:
        self.repo = repo
        self.host = host
        self.port = port
        self.process_provider = process_provider or (lambda: [])
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.bound_port: int = port

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        repo = self.repo
        proc_provider = self.process_provider

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                # Silence noisy HTTP access logs on stdout/stderr
                return

            def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)

            def _send_html(self, html: str, status: int = HTTPStatus.OK) -> None:
                raw = html.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                def q(name: str, default: str | None = None) -> str | None:
                    vals = qs.get(name)
                    if not vals or not vals[0].strip():
                        return default
                    return vals[0].strip()

                try:
                    if path in ("/", "/index.html"):
                        self._send_html(DASHBOARD_HTML)
                        return
                    if path == "/api/health":
                        self._send_json({"ok": True, "timestamp": utc_now_iso()})
                        return
                    if path == "/api/overview":
                        stats = repo.get_stats(
                            since=q("since", "1h"),
                            until=q("until"),
                            role=q("role"),
                            source=q("source"),
                        )
                        self._send_json(stats)
                        return
                    if path == "/api/connections":
                        limit = min(500, max(1, int(q("limit", "100") or "100")))
                        items = repo.list_connections(
                            since=q("since"),
                            until=q("until"),
                            role=q("role"),
                            source=q("source"),
                            destination=q("destination"),
                            limit=limit,
                        )
                        self._send_json({"connections": items, "count": len(items)})
                        return
                    if path == "/api/alerts":
                        limit = min(500, max(1, int(q("limit", "100") or "100")))
                        items = repo.list_alerts(
                            since=q("since"),
                            until=q("until"),
                            severity=q("severity"),
                            rule_id=q("rule"),
                            limit=limit,
                        )
                        self._send_json({"alerts": items, "count": len(items)})
                        return
                    if path == "/api/timeseries":
                        bucket = max(5, int(q("bucket", "60") or "60"))
                        pts = repo.get_timeseries(
                            since=q("since", "1h"),
                            until=q("until"),
                            bucket_seconds=bucket,
                        )
                        self._send_json({"points": pts, "bucket_seconds": bucket})
                        return
                    if path == "/api/processes":
                        procs = [p.to_dict() for p in proc_provider()]
                        self._send_json({"processes": procs, "count": len(procs)})
                        return
                    self._send_json({"error": "Not found", "path": path}, status=HTTPStatus.NOT_FOUND)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.INTERNAL_SERVER_ERROR)

        return Handler

    def start_background(self) -> tuple[str, int]:
        self._server = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        self.bound_port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="agy-web-dashboard",
            daemon=True,
        )
        self._thread.start()
        return self.host, self.bound_port

    def serve_forever(self) -> None:
        self._server = ThreadingHTTPServer((self.host, self.port), self._build_handler())
        self.bound_port = int(self._server.server_address[1])
        try:
            self._server.serve_forever(poll_interval=0.25)
        finally:
            self._server.server_close()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
