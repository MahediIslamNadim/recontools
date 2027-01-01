"""Unit tests for tools/subdomain_scope_auditor.py."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tools.subdomain_scope_auditor import (
    audit_subdomains,
    classify_tags,
    main,
    normalize_hostname,
    parse_scope_rules,
)


class TestSubdomainScopeAuditor(unittest.TestCase):
    def test_normalize_hostname(self) -> None:
        self.assertEqual(normalize_hostname("https://API.Example.COM:8443/v1"), "api.example.com")
        self.assertEqual(normalize_hostname("*.dev.example.com."), "*.dev.example.com")
        self.assertIsNone(normalize_hostname("# comment"))
        self.assertIsNone(normalize_hostname("not_a_domain"))
        self.assertIsNone(normalize_hostname("localhost"))

    def test_parse_scope_rules(self) -> None:
        inc, exc = parse_scope_rules([
            "# Bug bounty scope",
            "*.example.com",
            "api.partner.org",
            "!blog.example.com",
            "!*.sandbox.example.com",
        ])
        self.assertEqual(inc, ["*.example.com", "api.partner.org"])
        self.assertEqual(exc, ["blog.example.com", "*.sandbox.example.com"])

    def test_classify_tags(self) -> None:
        self.assertIn("admin_panel", classify_tags("admin-portal.example.com"))
        self.assertIn("api", classify_tags("api.example.com"))
        self.assertIn("non_prod", classify_tags("staging-web.example.com"))
        self.assertIn("cicd", classify_tags("jenkins.internal.example.com"))
        self.assertIn("internal", classify_tags("jenkins.internal.example.com"))

    def test_audit_subdomains_filtering_dedup_and_priority(self) -> None:
        raw = [
            "https://api.example.com/health",
            "API.EXAMPLE.COM",
            "admin.example.com",
            "vpn.example.com",
            "blog.example.com",
            "a.sandbox.example.com",
            "evil.other.com",
            "*.wildcard.example.com",
            "invalid host name",
            "www.example.com",
        ]
        scope = [
            "*.example.com",
            "!blog.example.com",
            "!*.sandbox.example.com",
        ]
        report = audit_subdomains(raw, scope)

        self.assertEqual(report.unique_valid_hosts, 7)
        self.assertEqual(report.invalid_or_wildcard_skipped, 2)
        self.assertEqual(report.in_scope_count, 4)
        self.assertEqual(report.excluded_count, 2)
        self.assertEqual(report.out_of_scope_count, 1)
        self.assertEqual([h.host for h in report.high_priority_hosts], ["admin.example.com", "vpn.example.com"])
        self.assertEqual(report.out_of_scope_hosts, ["evil.other.com"])
        md = report.to_markdown()
        self.assertIn("High-Priority In-Scope Targets", md)
        self.assertIn("admin.example.com", md)

    def test_cli_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            inp = tdir / "subs.txt"
            scp = tdir / "scope.txt"
            out = tdir / "report.json"
            inp.write_text("admin.example.com\nblog.example.com\nother.net\n", encoding="utf-8")
            scp.write_text("*.example.com\n!blog.example.com\n", encoding="utf-8")

            rc = main(["-i", str(inp), "-s", str(scp), "-f", "json", "-o", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["in_scope_count"], 1)
            self.assertEqual(data["excluded_count"], 1)
            self.assertEqual(data["out_of_scope_count"], 1)


if __name__ == "__main__":
    unittest.main()
