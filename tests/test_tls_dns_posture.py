"""Unit tests for tools/tls_dns_posture.py."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import sys
import unittest

_MOD_PATH = Path(__file__).resolve().parents[1] / "tools" / "tls_dns_posture.py"
_SPEC = importlib.util.spec_from_file_location("tls_dns_posture", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["tls_dns_posture"] = _MOD
_SPEC.loader.exec_module(_MOD)

analyze_caa_records = _MOD.analyze_caa_records
analyze_dmarc_record = _MOD.analyze_dmarc_record
analyze_spf_record = _MOD.analyze_spf_record
evaluate_tls_certificate = _MOD.evaluate_tls_certificate
matches_hostname = _MOD.matches_hostname
score_posture = _MOD.score_posture


class TestTlsDnsPosture(unittest.TestCase):
    def test_spf_strong_vs_vulnerable_and_lookup_limit(self) -> None:
        self.assertEqual(analyze_spf_record(["v=spf1 include:_spf.google.com -all"]), [])

        pass_all = analyze_spf_record(["v=spf1 +all"])
        self.assertTrue(any(f.code == "SPF_PASS_ALL" and f.severity == "critical" for f in pass_all))

        # 11 DNS lookups exceeds RFC 7208 limit of 10
        many_includes = "v=spf1 " + " ".join(f"include:d{i}.example.com" for i in range(11)) + " -all"
        over_limit = analyze_spf_record([many_includes])
        self.assertTrue(any(f.code == "SPF_LOOKUP_LIMIT" for f in over_limit))

    def test_dmarc_enforcement_and_reporting(self) -> None:
        strong = analyze_dmarc_record(["v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com"])
        self.assertEqual(strong, [])

        weak = analyze_dmarc_record(["v=DMARC1; p=none; pct=50"])
        codes = {f.code for f in weak}
        self.assertIn("DMARC_MONITOR_ONLY", codes)
        self.assertIn("DMARC_PARTIAL_PCT", codes)
        self.assertIn("DMARC_NO_RUA", codes)

    def test_caa_records(self) -> None:
        self.assertEqual(analyze_caa_records(['0 issue "letsencrypt.org"']), [])
        missing = analyze_caa_records([])
        self.assertEqual(missing[0].code, "CAA_MISSING")

    def test_hostname_wildcard_matching(self) -> None:
        self.assertTrue(matches_hostname("api.example.com", ["*.example.com"]))
        self.assertFalse(matches_hostname("a.b.example.com", ["*.example.com"]))
        self.assertFalse(matches_hostname("example.com", ["*.example.com"]))
        self.assertTrue(matches_hostname("example.com", ["example.com"]))

    def test_tls_certificate_checks_and_grading(self) -> None:
        now = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
        healthy = evaluate_tls_certificate(
            hostname="app.example.com",
            not_after=now + timedelta(days=60),
            san_entries=["*.example.com"],
            signature_algorithm="sha256WithRSAEncryption",
            key_bits=2048,
            key_type="RSA",
            is_self_signed=False,
            now=now,
        )
        self.assertEqual(healthy, [])
        self.assertEqual(score_posture("app.example.com", healthy).grade, "A")

        broken = evaluate_tls_certificate(
            hostname="wrong.example.org",
            not_after=now - timedelta(days=2),
            san_entries=["*.example.com"],
            signature_algorithm="sha1WithRSAEncryption",
            key_bits=1024,
            key_type="RSA",
            is_self_signed=True,
            now=now,
        )
        codes = {f.code for f in broken}
        self.assertEqual(
            codes,
            {"TLS_EXPIRED", "TLS_SELF_SIGNED", "TLS_SAN_MISMATCH", "TLS_WEAK_SIG", "TLS_WEAK_RSA_KEY"},
        )
        report = score_posture("wrong.example.org", broken)
        self.assertEqual(report.grade, "F")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.to_dict()["target"], "wrong.example.org")


if __name__ == "__main__":
    unittest.main()
