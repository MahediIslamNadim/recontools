"""Unit tests for offline robots.txt, sitemap.xml, and RFC 9116 security.txt auditor."""

from __future__ import annotations

from datetime import datetime, timezone
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.surface_policy_auditor import (  # noqa: E402
    audit_robots_txt,
    audit_security_txt,
    audit_sitemap_xml,
)


class TestSurfacePolicyAuditor(unittest.TestCase):
    def test_robots_txt_flags_sensitive_disallowed_paths(self) -> None:
        robots = """
        User-agent: *
        Disallow: /public-search
        Disallow: /admin/login
        Disallow: /.env.production
        Disallow: /backup/db.sql
        Allow: /blog/
        Sitemap: https://example.com/sitemap.xml
        """
        report = audit_robots_txt(robots)
        self.assertEqual(len(report.disallowed_paths), 4)
        self.assertEqual(report.sitemaps, ("https://example.com/sitemap.xml",))
        high = [f for f in report.findings if f.severity == "HIGH"]
        med = [f for f in report.findings if f.severity == "MEDIUM"]
        self.assertEqual(len(high), 2)
        self.assertEqual(len(med), 1)

    def test_security_txt_valid_and_expired(self) -> None:
        now = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
        valid_txt = """
        Contact: mailto:security@example.com
        Expires: 2027-06-01T00:00:00Z
        Policy: https://example.com/security-policy
        Canonical: https://example.com/.well-known/security.txt
        """
        rep_ok = audit_security_txt(valid_txt, now_utc=now)
        self.assertTrue(rep_ok.valid_rfc9116)
        self.assertFalse(rep_ok.is_expired)
        self.assertEqual(rep_ok.issues, ())

        expired_txt = """
        Contact: http://insecure.example.com/sec
        Expires: 2026-01-01T00:00:00Z
        """
        rep_bad = audit_security_txt(expired_txt, now_utc=now)
        self.assertFalse(rep_bad.valid_rfc9116)
        self.assertTrue(rep_bad.is_expired)
        self.assertGreaterEqual(len(rep_bad.issues), 3)

    def test_sitemap_xml_parses_and_blocks_xxe(self) -> None:
        sitemap = """<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.com/home</loc></url>
          <url><loc>https://example.com/staging/debug</loc></url>
          <url><loc>https://example.com/home</loc></url>
        </urlset>
        """
        rep = audit_sitemap_xml(sitemap)
        self.assertEqual(rep.total_urls, 2)
        self.assertEqual(rep.unique_hosts, ("example.com",))
        self.assertEqual(len(rep.findings), 1)
        self.assertEqual(rep.findings[0].severity, "HIGH")

        xxe_payload = """<?xml version="1.0"?>
        <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
        <urlset><url><loc>&xxe;</loc></url></urlset>
        """
        with self.assertRaises(ValueError):
            audit_sitemap_xml(xxe_payload)


if __name__ == "__main__":
    unittest.main()
