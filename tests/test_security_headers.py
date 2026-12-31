"""Unit tests for tools/security_headers.py."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "security_headers_mod", str(ROOT / "tools" / "security_headers.py")
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["security_headers_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


sh = _load_module()


class TestTargetUrlValidation(unittest.TestCase):
    def test_accepts_https_and_defaults_bare_domain(self) -> None:
        self.assertEqual(sh.normalize_target_url("example.com"), "https://example.com")
        self.assertEqual(sh.normalize_target_url("https://sub.example.com/login"), "https://sub.example.com/login")

    def test_rejects_unsafe_schemes_and_private_ips(self) -> None:
        for bad in (
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://localhost:8080",
            "http://127.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sh.normalize_target_url(bad)

    def test_allow_private_permits_localhost(self) -> None:
        self.assertEqual(
            sh.normalize_target_url("http://127.0.0.1:5001", allow_private=True),
            "http://127.0.0.1:5001",
        )


class TestSecurityHeaderAudit(unittest.TestCase):
    def test_fully_hardened_https_headers_grade_a_plus(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        }
        cookies = ["session=abc123; Secure; HttpOnly; SameSite=Strict"]
        report = sh.audit_headers("https://example.com", headers, set_cookie_headers=cookies)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertEqual(report.to_dict()["summary"]["fail"], 0)
        self.assertEqual(report.to_dict()["summary"]["warn"], 0)

    def test_missing_headers_disclosure_and_weak_cookies_penalized(self) -> None:
        headers = {
            "Server": "Apache/2.4.57 (Ubuntu)",
            "X-Powered-By": "PHP/8.1.2",
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            "Referrer-Policy": "unsafe-url",
        }
        cookies = ["sid=xyz; SameSite=None"]
        report = sh.audit_headers("https://example.com", headers, set_cookie_headers=cookies)
        self.assertLess(report.score, 60)
        self.assertIn(report.grade, ("D", "F", "C"))
        names = {f.name: f.status for f in report.findings}
        self.assertEqual(names["Strict-Transport-Security"], "FAIL")
        self.assertEqual(names["Content-Security-Policy"], "WARN")
        self.assertEqual(names["X-Content-Type-Options"], "FAIL")
        self.assertEqual(names["server"], "WARN")
        self.assertEqual(names["x-powered-by"], "WARN")
        self.assertEqual(names["Set-Cookie:sid"], "WARN")

    def test_cli_json_output_and_fail_below_grade(self) -> None:
        weak_report = sh.audit_headers("https://example.com", {})
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "audit.json"
            buf = io.StringIO()
            with mock.patch.object(sh, "fetch_and_audit", return_value=weak_report), mock.patch(
                "sys.stdout", buf
            ):
                rc = sh.main(
                    [
                        "--url",
                        "https://example.com",
                        "--json",
                        "--output",
                        str(out_path),
                        "--fail-below-grade",
                        "B",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertTrue(out_path.exists())
            saved = json.loads(out_path.read_text(encoding="utf-8"))
            stdout_data = json.loads(buf.getvalue())
            self.assertEqual(saved["grade"], weak_report.grade)
            self.assertEqual(stdout_data["score"], weak_report.score)


if __name__ == "__main__":
    unittest.main()
