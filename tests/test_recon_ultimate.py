"""Comprehensive offline unit & integration tests for ReconTools Ultimate."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recon_ultimate.cli import main as cli_main  # noqa: E402
from recon_ultimate.modules import redact_secret  # noqa: E402
from recon_ultimate.pipeline import run_offline_bundle_audit  # noqa: E402
from recon_ultimate.reporter import render_html, render_json, render_markdown  # noqa: E402
from recon_ultimate.scope import ScopeGuard  # noqa: E402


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

    def test_full_six_pillar_offline_audit_and_redaction(self) -> None:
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
                "headers": {"Server": "nginx/1.18.0", "X-Powered-By": "Express 4.17"},
                "set_cookies": ["session_id=abc123; Path=/"],
            },
            "surface": {
                "robots_txt": "User-agent: *\nDisallow: /.env\nDisallow: /admin/panel\n",
                "security_txt": "Contact: mailto:sec@example.com\nExpires: 2026-01-01T00:00:00Z\n",
            },
            "js_bundles": [
                {
                    "name": "main.bundle.js",
                    "content": (
                        f'const key = "{fake_key}";\n'
                        'fetch("/api/v1/internal/users");\n'
                        "//# sourceMappingURL=main.bundle.js.map\n"
                    ),
                }
            ],
        }
        now = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
        report = run_offline_bundle_audit(bundle, now_utc=now)

        self.assertEqual(report.grade, "F")
        self.assertGreaterEqual(report.risk_score, 80)
        self.assertGreaterEqual(report.severity_counts["CRITICAL"], 2)  # Expired TLS + leaked key
        self.assertGreaterEqual(report.severity_counts["HIGH"], 3)  # SPF +all, takeover, TLSv1.1, .env

        # Ensure raw secret is NEVER leaked in JSON, Markdown, or HTML reports
        json_out = render_json(report)
        md_out = render_markdown(report)
        html_out = render_html(report)
        self.assertNotIn(fake_key, json_out)
        self.assertNotIn(fake_key, md_out)
        self.assertNotIn(fake_key, html_out)
        self.assertIn(redact_secret(fake_key), html_out)

    def test_cli_dry_run_and_offline_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "bundle.json"
            bundle_path.write_text(
                json.dumps({"target": "clean.example.com", "dns": {"txt": ["v=spf1 -all", "v=DMARC1; p=reject"], "caa": ["0 issue letsencrypt.org"]}}),
                encoding="utf-8",
            )
            out_dir = Path(tmp) / "out"
            rc1 = cli_main(["audit-offline", "-b", str(bundle_path), "-o", str(out_dir), "--format", "all"])
            self.assertEqual(rc1, 0)
            self.assertTrue((out_dir / "clean.example.com_report.json").exists())
            self.assertTrue((out_dir / "clean.example.com_report.md").exists())
            self.assertTrue((out_dir / "clean.example.com_report.html").exists())

            rc2 = cli_main(["scan", "-t", "api.example.com", "--scope", "example.com", "--dry-run"])
            self.assertEqual(rc2, 0)

            rc3 = cli_main(["scan", "-t", "127.0.0.1", "--dry-run"])
            self.assertEqual(rc3, 2)  # Blocked by SSRF guard


if __name__ == "__main__":
    unittest.main()
