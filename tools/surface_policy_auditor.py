"""Offline robots.txt, sitemap.xml, and RFC 9116 security.txt surface & disclosure auditor.

Pure-Python, zero-dependency defensive recon analyzer for ReconTools that inspects
captured web disclosure artifacts offline (no network requests) to flag exposed
sensitive paths, malformed/expired RFC 9116 security.txt policies, and high-value
sitemap endpoints while blocking XXE/DOCTYPE payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
from typing import Tuple
from urllib.parse import urlparse
import xml.etree.ElementTree as ET


HIGH_RISK_PATH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Exposed .env / secrets file", re.compile(r"(?i)(^|/)\.env(\.|$)|secrets?\b|credentials?\b")),
    ("Exposed VCS metadata (.git/.svn)", re.compile(r"(?i)(^|/)\.(git|svn|hg)(/|$)")),
    ("Database / backup dump path", re.compile(r"(?i)(backup|dump|sql|db_?admin|phpmyadmin|adminer)")),
    ("Debug / actuator / metrics endpoint", re.compile(r"(?i)(actuator|debug|phpinfo|server-status|metrics|swagger|graphql)")),
)

MEDIUM_RISK_PATH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Admin / management panel path", re.compile(r"(?i)(^|/)(admin|wp-admin|cpanel|manage|dashboard|portal)(/|$)")),
    ("Internal / staging / dev path", re.compile(r"(?i)(^|/)(internal|staging|dev|test|qa|private|beta)(/|$)")),
    ("API / upload / config path", re.compile(r"(?i)(^|/)(api|config|uploads?|cgi-bin)(/|$)")),
)


@dataclass(frozen=True)
class PathFinding:
    path: str
    severity: str  # "HIGH" | "MEDIUM"
    reason: str


@dataclass(frozen=True)
class RobotsAuditReport:
    disallowed_paths: Tuple[str, ...]
    allowed_paths: Tuple[str, ...]
    sitemaps: Tuple[str, ...]
    findings: Tuple[PathFinding, ...]


@dataclass(frozen=True)
class SecurityTxtReport:
    valid_rfc9116: bool
    contacts: Tuple[str, ...]
    expires_raw: str | None
    is_expired: bool | None
    expiring_soon: bool | None
    present_fields: Tuple[str, ...]
    issues: Tuple[str, ...]


@dataclass(frozen=True)
class SitemapAuditReport:
    total_urls: int
    unique_hosts: Tuple[str, ...]
    findings: Tuple[PathFinding, ...]


def _classify_path(path: str) -> PathFinding | None:
    for reason, pat in HIGH_RISK_PATH_PATTERNS:
        if pat.search(path):
            return PathFinding(path=path, severity="HIGH", reason=reason)
    for reason, pat in MEDIUM_RISK_PATH_PATTERNS:
        if pat.search(path):
            return PathFinding(path=path, severity="MEDIUM", reason=reason)
    return None


def audit_robots_txt(content: str) -> RobotsAuditReport:
    """Parse robots.txt offline and flag sensitive disclosed paths."""
    disallowed: list[str] = []
    allowed: list[str] = []
    sitemaps: list[str] = []
    seen_disallowed: set[str] = set()
    seen_allowed: set[str] = set()
    seen_sitemaps: set[str] = set()

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        directive = key.strip().lower()
        value = val.strip()
        if not value:
            continue

        if directive == "disallow" and value not in seen_disallowed:
            seen_disallowed.add(value)
            disallowed.append(value)
        elif directive == "allow" and value not in seen_allowed:
            seen_allowed.add(value)
            allowed.append(value)
        elif directive == "sitemap" and value not in seen_sitemaps:
            seen_sitemaps.add(value)
            sitemaps.append(value)

    findings: list[PathFinding] = []
    for path in disallowed:
        finding = _classify_path(path)
        if finding is not None:
            findings.append(finding)

    return RobotsAuditReport(
        disallowed_paths=tuple(disallowed),
        allowed_paths=tuple(allowed),
        sitemaps=tuple(sitemaps),
        findings=tuple(findings),
    )


def audit_security_txt(
    content: str,
    *,
    now_utc: datetime | None = None,
    warn_days: int = 30,
) -> SecurityTxtReport:
    """Validate an RFC 9116 security.txt document offline."""
    ref_now = now_utc or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    contacts: list[str] = []
    fields: list[str] = []
    seen_fields: set[str] = set()
    expires_raw: str | None = None
    issues: list[str] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        field = key.strip()
        field_lower = field.lower()
        value = val.strip()
        if not value:
            continue

        if field_lower not in seen_fields:
            seen_fields.add(field_lower)
            fields.append(field)

        if field_lower == "contact":
            contacts.append(value)
            if not (value.startswith("https://") or value.startswith("mailto:") or value.startswith("tel:")):
                issues.append(f"Contact URI '{value}' should use https://, mailto:, or tel:.")
        elif field_lower == "expires":
            expires_raw = value

    if not contacts:
        issues.append("Missing mandatory RFC 9116 'Contact' field.")

    is_expired: bool | None = None
    expiring_soon: bool | None = None
    if expires_raw is None:
        issues.append("Missing mandatory RFC 9116 'Expires' field.")
    else:
        try:
            iso_str = expires_raw[:-1] + "+00:00" if expires_raw.endswith("Z") else expires_raw
            exp_dt = datetime.fromisoformat(iso_str)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            is_expired = exp_dt <= ref_now
            expiring_soon = (not is_expired) and (exp_dt <= ref_now + timedelta(days=warn_days))
            if is_expired:
                issues.append(f"security.txt expired at {expires_raw}.")
            elif expiring_soon:
                issues.append(f"security.txt expires within {warn_days} days ({expires_raw}).")
        except ValueError:
            issues.append(f"Invalid ISO-8601 'Expires' timestamp: '{expires_raw}'.")

    if "policy" not in seen_fields:
        issues.append("Recommended 'Policy' field is absent.")
    if "canonical" not in seen_fields:
        issues.append("Recommended 'Canonical' field is absent.")

    valid = bool(contacts) and expires_raw is not None and is_expired is False and not any(
        "Invalid ISO-8601" in msg or "Contact URI" in msg for msg in issues
    )

    return SecurityTxtReport(
        valid_rfc9116=valid,
        contacts=tuple(contacts),
        expires_raw=expires_raw,
        is_expired=is_expired,
        expiring_soon=expiring_soon,
        present_fields=tuple(fields),
        issues=tuple(issues),
    )


def audit_sitemap_xml(xml_content: str) -> SitemapAuditReport:
    """Safely parse sitemap.xml (rejecting DOCTYPE/XXE) and flag sensitive URLs."""
    if re.search(r"(?i)<!\s*(DOCTYPE|ENTITY)\b", xml_content):
        raise ValueError("Refusing XML containing DOCTYPE or ENTITY declarations (XXE guard).")

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed sitemap XML: {exc}") from exc

    urls: list[str] = []
    seen_urls: set[str] = set()
    hosts: list[str] = []
    seen_hosts: set[str] = set()
    findings: list[PathFinding] = []

    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower()
        if tag == "loc" and elem.text:
            url = elem.text.strip()
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            urls.append(url)

            parsed = urlparse(url)
            if parsed.hostname and parsed.hostname not in seen_hosts:
                seen_hosts.add(parsed.hostname)
                hosts.append(parsed.hostname)

            finding = _classify_path(parsed.path or "/")
            if finding is not None:
                findings.append(PathFinding(path=url, severity=finding.severity, reason=finding.reason))

    return SitemapAuditReport(
        total_urls=len(urls),
        unique_hosts=tuple(hosts),
        findings=tuple(findings),
    )
