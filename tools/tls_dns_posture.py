"""Offline-capable DNS email-security (SPF/DMARC/CAA) and TLS certificate posture auditor.

Zero external dependencies; safe to run on passive recon outputs or live metadata
without making unauthorized network requests.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Sequence


_SPF_LOOKUP_MECHANISMS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")
_WEAK_SIG_ALGS = ("md5", "sha1", "sha-1")


@dataclass
class Finding:
    category: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    code: str
    message: str


@dataclass
class PostureReport:
    target: str
    score: int
    grade: str
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "findings": [asdict(f) for f in self.findings],
            "metadata": self.metadata,
        }


def analyze_spf_record(txt_records: Sequence[str]) -> List[Finding]:
    """Audit SPF TXT records for RFC 7208 lookup limits and qualifier strength."""
    spf_records = [r.strip() for r in txt_records if r.strip().lower().startswith("v=spf1")]
    findings: List[Finding] = []

    if not spf_records:
        findings.append(
            Finding("spf", "high", "SPF_MISSING", "No v=spf1 record found; domain is vulnerable to email spoofing.")
        )
        return findings

    if len(spf_records) > 1:
        findings.append(
            Finding("spf", "high", "SPF_MULTIPLE", f"Multiple SPF records ({len(spf_records)}) cause RFC 7208 PermError.")
        )

    record = spf_records[0]
    tokens = record.split()[1:]
    dns_lookups = 0
    all_qualifier: Optional[str] = None

    for tok in tokens:
        low = tok.lower()
        if low.endswith("all") and low in ("all", "+all", "-all", "~all", "?all"):
            all_qualifier = "+" if low == "all" else low[0]
            continue
        stripped = low.lstrip("+-~?")
        if stripped.startswith(("include:", "exists:", "redirect=")) or stripped in ("a", "mx", "ptr") or stripped.startswith(("a:", "a/", "mx:", "mx/", "ptr:")):
            dns_lookups += 1
        if stripped == "ptr" or stripped.startswith("ptr:"):
            findings.append(
                Finding("spf", "low", "SPF_DEPRECATED_PTR", "Deprecated 'ptr' mechanism detected in SPF record.")
            )

    if dns_lookups > 10:
        findings.append(
            Finding("spf", "high", "SPF_LOOKUP_LIMIT", f"SPF requires {dns_lookups} DNS lookups (RFC 7208 max is 10).")
        )

    if all_qualifier == "+":
        findings.append(
            Finding("spf", "critical", "SPF_PASS_ALL", "SPF uses '+all', permitting any host on the internet to spoof mail.")
        )
    elif all_qualifier == "?":
        findings.append(
            Finding("spf", "medium", "SPF_NEUTRAL_ALL", "SPF uses '?all' (neutral), offering no spoofing enforcement.")
        )
    elif all_qualifier is None and not any(t.lower().startswith("redirect=") for t in tokens):
        findings.append(
            Finding("spf", "medium", "SPF_NO_ALL", "SPF lacks a terminal '-all' or '~all' mechanism.")
        )

    return findings


def analyze_dmarc_record(txt_records: Sequence[str]) -> List[Finding]:
    """Audit _dmarc TXT records for enforcement policy, pct, and reporting URIs."""
    dmarc_records = [r.strip() for r in txt_records if r.strip().lower().startswith("v=dmarc1")]
    findings: List[Finding] = []

    if not dmarc_records:
        findings.append(
            Finding("dmarc", "high", "DMARC_MISSING", "No v=DMARC1 record found at _dmarc subdomain.")
        )
        return findings

    if len(dmarc_records) > 1:
        findings.append(
            Finding("dmarc", "high", "DMARC_MULTIPLE", "Multiple DMARC records detected; receivers may ignore all of them.")
        )

    tags: Dict[str, str] = {}
    for part in dmarc_records[0].split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    policy = tags.get("p", "").lower()
    if policy == "none":
        findings.append(
            Finding("dmarc", "medium", "DMARC_MONITOR_ONLY", "DMARC policy is 'p=none' (monitor-only, no enforcement).")
        )
    elif policy not in ("quarantine", "reject"):
        findings.append(
            Finding("dmarc", "high", "DMARC_INVALID_POLICY", f"Invalid or missing DMARC policy tag: p='{policy}'.")
        )

    if "pct" in tags:
        try:
            pct = int(tags["pct"])
            if pct < 100:
                findings.append(
                    Finding("dmarc", "low", "DMARC_PARTIAL_PCT", f"DMARC enforcement applies to only pct={pct}% of mail.")
                )
        except ValueError:
            findings.append(
                Finding("dmarc", "medium", "DMARC_INVALID_PCT", f"Malformed DMARC pct value: '{tags['pct']}'.")
            )

    if "rua" not in tags:
        findings.append(
            Finding("dmarc", "low", "DMARC_NO_RUA", "No aggregate reporting URI (rua=) configured in DMARC record.")
        )

    return findings


def analyze_caa_records(caa_records: Sequence[str]) -> List[Finding]:
    """Audit DNS CAA records for CA issuance restrictions."""
    cleaned = [r.strip() for r in caa_records if r.strip()]
    if not cleaned:
        return [
            Finding("caa", "low", "CAA_MISSING", "No DNS CAA records found; any public CA may issue certificates.")
        ]

    has_issue = any(re.search(r"\bissue\b", r, flags=re.IGNORECASE) for r in cleaned)
    if not has_issue:
        return [
            Finding("caa", "low", "CAA_NO_ISSUE_TAG", "CAA records present but no 'issue' tag found.")
        ]
    return []


def matches_hostname(hostname: str, san_entries: Sequence[str]) -> bool:
    """RFC 6125-style exact and single-label wildcard SAN hostname match."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    for raw in san_entries:
        pattern = raw.strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern == host:
            return True
        if pattern.startswith("*.") and pattern.count("*") == 1:
            suffix = pattern[1:]  # ".example.com"
            if host.endswith(suffix) and "." not in host[: -len(suffix)] and len(host) > len(suffix):
                return True
    return False


def evaluate_tls_certificate(
    hostname: str,
    not_after: datetime,
    san_entries: Sequence[str],
    signature_algorithm: str = "sha256WithRSAEncryption",
    key_bits: int = 2048,
    key_type: str = "RSA",
    is_self_signed: bool = False,
    now: Optional[datetime] = None,
    expiry_warn_days: int = 14,
) -> List[Finding]:
    """Evaluate TLS certificate validity, SAN match, key strength, and signature algorithm."""
    ref_now = now or datetime.now(timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    findings: List[Finding] = []
    days_left = (not_after - ref_now).total_seconds() / 86400.0

    if days_left <= 0:
        findings.append(
            Finding("tls", "critical", "TLS_EXPIRED", f"TLS certificate expired {abs(days_left):.1f} days ago.")
        )
    elif days_left <= expiry_warn_days:
        findings.append(
            Finding("tls", "medium", "TLS_EXPIRING_SOON", f"TLS certificate expires in {days_left:.1f} days.")
        )

    if is_self_signed:
        findings.append(
            Finding("tls", "high", "TLS_SELF_SIGNED", "TLS certificate is self-signed.")
        )

    if not matches_hostname(hostname, san_entries):
        findings.append(
            Finding("tls", "critical", "TLS_SAN_MISMATCH", f"Hostname '{hostname}' does not match certificate SANs.")
        )

    sig_low = signature_algorithm.lower()
    if any(weak in sig_low for weak in _WEAK_SIG_ALGS):
        findings.append(
            Finding("tls", "high", "TLS_WEAK_SIG", f"Weak certificate signature algorithm: {signature_algorithm}.")
        )

    ktype = key_type.upper()
    if ktype == "RSA" and key_bits < 2048:
        findings.append(
            Finding("tls", "high", "TLS_WEAK_RSA_KEY", f"RSA key size {key_bits} bits is below 2048-bit minimum.")
        )
    elif ktype in ("EC", "ECDSA") and key_bits < 256:
        findings.append(
            Finding("tls", "high", "TLS_WEAK_EC_KEY", f"ECDSA key size {key_bits} bits is below 256-bit minimum.")
        )

    return findings


def score_posture(target: str, findings: Sequence[Finding]) -> PostureReport:
    """Compute a 0–100 posture score and letter grade from findings."""
    penalties = {
        "critical": 35,
        "high": 20,
        "medium": 10,
        "low": 5,
        "info": 0,
    }
    score = 100
    for f in findings:
        score -= penalties.get(f.severity.lower(), 5)
    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    return PostureReport(
        target=target,
        score=score,
        grade=grade,
        findings=list(findings),
        metadata={"finding_count": len(findings)},
    )
