"""Comprehensive offline unit & integration tests for ReconTools Ultimate v2.1."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recon_ultimate.cli import main as cli_main  # noqa: E402
from recon_ultimate.diff_engine import diff_reports, render_diff_markdown  # noqa: E402
from recon_ultimate.modules import redact_secret  # noqa: E402
from recon_ultimate.passive import parse_crtsh_json, parse_wayback_cdx, prioritize_subdomains  # noqa: E402
from recon_ultimate.pipeline import run_offline_bundle_audit  # noqa: E402
from recon_ultimate.reporter import render_csv, render_html, render_json, render_markdown, render_sarif  # noqa: E402
from recon_ultimate.scope import ScopeGuard  # noqa: E402
from recon_ultimate.web_intel import audit_cors_headers, classify_url_parameters, fingerprint_tech_stack  # noqa: E402
from recon_ultimate.web_server import create_local_server  # noqa: E402


class TestReconUltimate(unittest.TestCase):
    def test_scope_guard_enforces_allowlist_denylist_and_ssrf(self) -> None:
        guard = ScopeGuard(allowlist=["*.example.com"], denylist=["payments.example.com"])
        in_scope, decisions = guard.filter_targets([
            "https://api.example.com/v1",
            "payments.example.com",
            "127.0.0.1",
            "10.0.0.5",
            "evil.org",
            "API.EXAMPLE.COM",
        ])
        self.assertEqual(in_scope, ("api.example.com",))
        self.assertEqual(len(decisions), 6)
        self.assertFalse(guard.evaluate("169.254.169.254").in_scope)

    def test_passive_parsers_and_subdomain_prioritizer(self) -> None:
        crt_raw = json.dumps([
            {"name_value": "*.admin.example.com\nblog.example.com"},
            {"name_value": "staging-api.example.com"},
            {"name_value": "unrelated.other.org"},
        ])
        subs = parse_crtsh_json(crt_raw, "example.com")
        self.assertEqual(subs, ("admin.example.com", "blog.example.com", "staging-api.example.com"))

        ranked = prioritize_subdomains(subs)
        self.assertEqual(ranked[0].hostname, "admin.example.com")
        self.assertEqual(ranked[0].priority, "P0")
        self.assertEqual(ranked[1].priority, "P1")
        self.assertEqual(ranked[2].priority, "P2")

        cdx_raw = json.dumps([
            ["original"],
            ["https://example.com/backup.sql"],
            ["https://example.com/search?redirect=https://evil.test&user_id=42"],
            ["https://example.com/about"],
        ])
        wb = parse_wayback_cdx(cdx_raw)
        self.assertEqual(wb.total_urls, 3)
        self.assertEqual(len(wb.interesting_urls), 1)
        self.assertEqual(len(wb.parameterized_urls), 1)

        surfaces = classify_url_parameters(wb.parameterized_urls)
        cats = {s.category for s in surfaces}
        self.assertIn("REDIRECT_SSRF", cats)
        self.assertIn("IDOR_OBJECT_REF", cats)

    def test_cors_and_tech_fingerprinter(self) -> None:
        headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
            "CF-Ray": "89ab-DAC",
            "X-Powered-By": "Next.js",
        }
        cors = audit_cors_headers("https://app.example.com/api", headers)
        self.assertEqual(len(cors), 1)
        self.assertEqual(cors[0].severity, "CRITICAL")

        techs = fingerprint_tech_stack(headers, html_body='<script src="/_next/static/chunk.js"></script>')
        names = {t.name for t in techs}
        self.assertIn("Cloudflare", names)
        self.assertIn("Next.js", names)

    def test_full_offline_audit_sarif_csv_and_diff_engine(self) -> None:
        fake_key = "AIza" + "B" * 35
        bundle = {
            "target": "app.example.com",
            "resolved_ips": ["93.184.216.34"],
            "dns": {
                "txt": ["v=spf1 +all"],
                "caa": [],
                "cnames": {"blog.example.com": "old-site.herokuapp.com"},
            },
            "tls": {
                "version": "TLSv1.1",
                "not_after_utc": "2026-12-01T00:00:00Z",
                "sans": ["app.example.com", "staging.example.com"],
            },
            "http": {
                "url": "https://app.example.com/",
                "headers": {
                    "Server": "nginx/1.18.0",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
                "set_cookies": ["session_id=abc123; Path=/"],
            },
            "surface": {
                "robots_txt": "User-agent: *\nDisallow: /.env\n",
                "security_txt": "Contact: mailto:sec@example.com\nExpires: 2026-01-01T00:00:00Z\n",
            },
            "js_bundles": [{"name": "main.js", "content": f'const k = "{fake_key}"; fetch("/api/v1/admin");'}],
            "subdomains": ["sso.example.com", "www.example.com"],
            "historical_urls": ["https://app.example.com/view?file=report.pdf&user_id=9"],
        }
        now = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
        report = run_offline_bundle_audit(bundle, now_utc=now)

        self.assertEqual(report.grade, "F")
        self.assertIn("Nginx (Web Server)", report.technologies)

        json_out = render_json(report)
        md_out = render_markdown(report)
        html_out = render_html(report)
        sarif_out = render_sarif(report)
        csv_out = render_csv(report)
        for blob in (json_out, md_out, html_out, sarif_out, csv_out):
            self.assertNotIn(fake_key, blob)
        self.assertIn(redact_secret(fake_key), html_out)
        self.assertEqual(json.loads(sarif_out)["version"], "2.1.0")

        base_payload = json.loads(json_out)
        improved_bundle = {"target": "app.example.com", "resolved_ips": ["93.184.216.34", "93.184.216.35"], "dns": {"txt": ["v=spf1 -all", "v=DMARC1; p=reject"], "caa": ["0 issue letsencrypt.org"]}}
        curr_payload = json.loads(render_json(run_offline_bundle_audit(improved_bundle, now_utc=now)))
        diff = diff_reports(base_payload, curr_payload)
        self.assertLess(diff.score_delta, 0)
        self.assertEqual(diff.new_ips, ("93.184.216.35",))
        self.assertIn("Improved", render_diff_markdown(diff))

    def test_cli_all_formats_diff_and_local_web_console(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            b1 = Path(tmp) / "b1.json"
            b1.write_text(json.dumps({"target": "clean.example.com", "dns": {"txt": ["v=spf1 -all", "v=DMARC1; p=reject"], "caa": ["0 issue letsencrypt.org"]}}), encoding="utf-8")
            out_dir = Path(tmp) / "out"
            self.assertEqual(cli_main(["audit-offline", "-b", str(b1), "-o", str(out_dir), "--format", "all"]), 0)
            for ext in ("json", "md", "html", "sarif", "csv"):
                self.assertTrue((out_dir / f"clean.example.com_report.{ext}").exists())

            r_json = out_dir / "clean.example.com_report.json"
            diff_md = out_dir / "diff.md"
            self.assertEqual(cli_main(["diff", "--baseline", str(r_json), "--current", str(r_json), "-o", str(diff_md)]), 0)
            self.assertTrue(diff_md.exists())

            server, url = create_local_server(port=0)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(url + "/", timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn(b"ReconTools Ultimate", resp.read())
                req = urllib.request.Request(
                    url + "/api/audit-offline",
                    data=b1.read_bytes(),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn(b"clean.example.com", resp.read())
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
