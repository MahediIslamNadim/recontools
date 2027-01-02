"""Zero-dependency local Web UI (127.0.0.1 only) for ReconTools Ultimate."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from typing import Tuple

from recon_ultimate.pipeline import run_offline_bundle_audit
from recon_ultimate.reporter import render_html
from recon_ultimate.scope import ScopeGuard

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ReconTools Ultimate — Local Console</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 28px; }
    .box { max-width: 880px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 22px; }
    h1 { margin-top: 0; color: #38bdf8; }
    textarea, input { width: 100%; box-sizing: border-box; background: #0f172a; color: #e2e8f0; border: 1px solid #475569; border-radius: 8px; padding: 10px; font-family: ui-monospace, monospace; margin: 8px 0 14px; }
    button { background: #0284c7; color: #fff; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 600; cursor: pointer; }
    button:hover { background: #0369a1; }
    pre { background: #0f172a; padding: 12px; border-radius: 8px; overflow-x: auto; }
  </style>
</head>
<body>
  <div class="box">
    <h1>ReconTools Ultimate v2.1 — Local Console</h1>
    <p>Bound strictly to <code>127.0.0.1</code>. Paste an offline JSON artifact bundle below to render an instant executive dashboard.</p>
    <textarea id="bundle" rows="12">{
  "target": "demo.example.com",
  "dns": { "txt": ["v=spf1 +all"], "caa": [] },
  "http": { "url": "https://demo.example.com/", "headers": { "Server": "nginx/1.18.0" } }
}</textarea>
    <button onclick="runAudit()">Run Offline Audit &amp; Open Dashboard</button>
    <div id="err" style="color:#f87171;margin-top:10px;"></div>
  </div>
  <script>
    async function runAudit() {
      document.getElementById('err').textContent = '';
      try {
        const res = await fetch('/api/audit-offline', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: document.getElementById('bundle').value
        });
        if (!res.ok) throw new Error(await res.text());
        const html = await res.text();
        document.open(); document.write(html); document.close();
      } catch (e) {
        document.getElementById('err').textContent = 'Error: ' + e.message;
      }
    }
  </script>
</body>
</html>
"""


class _ReconUIHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404, "Not Found")

    def do_POST(self) -> None:  # noqa: N802
        length = min(int(self.headers.get("Content-Length", "0")), 1_000_000)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")

        if self.path == "/api/audit-offline":
            try:
                bundle = json.loads(raw)
                report = run_offline_bundle_audit(bundle)
                html_out = render_html(report).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_out)))
                self.end_headers()
                self.wfile.write(html_out)
            except (json.JSONDecodeError, ValueError) as exc:
                msg = f"Invalid bundle payload: {exc}".encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)
            return

        if self.path == "/api/scope-check":
            try:
                payload = json.loads(raw)
                guard = ScopeGuard(payload.get("allowlist", ()), payload.get("denylist", ()))
                in_scope, _ = guard.filter_targets(payload.get("targets", ()))
                out = json.dumps({"in_scope": list(in_scope)}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            except (json.JSONDecodeError, ValueError) as exc:
                self.send_error(400, str(exc))
            return

        self.send_error(404, "Not Found")


def create_local_server(port: int = 8787) -> Tuple[HTTPServer, str]:
    """Bind strictly to 127.0.0.1 to prevent accidental LAN/WAN exposure."""
    server = HTTPServer(("127.0.0.1", port), _ReconUIHandler)
    actual_port = server.server_address[1]
    return server, f"http://127.0.0.1:{actual_port}"
