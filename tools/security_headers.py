#!/usr/bin/env python3
"""HTTP Security Header, Cookie Hygiene & Information-Disclosure Auditor.

Evaluates HTTP response headers and Set-Cookie attributes against OWASP
security header best practices, producing a weighted 0-100 posture score,
letter grade (A+ to F), and structured JSON/CLI findings.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover - optional for offline/unit-test usage
    requests = None  # type: ignore[assignment]

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = "ReconTools-HeaderAuditor/1.0 (+https://github.com/MahediIslamNadim/recontools)"

GRADE_ORDER = ("F", "D", "C", "B", "A", "A+")

# Headers that commonly leak server/framework version details
DISCLOSURE_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
)

VERSION_RE = re.compile(r"\d+\.\d+")
MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class HeaderFinding:
    """Single security header, disclosure, or cookie audit finding."""

    category: str      # "header", "disclosure", or "cookie"
    name: str
    status: str        # "PASS", "WARN", or "FAIL"
    severity: str      # "INFO", "LOW", "MEDIUM", "HIGH"
    detail: str
    recommendation: str = ""


@dataclass(frozen=True)
class HeaderAuditReport:
    """Complete HTTP security posture report for a target URL."""

    url: str
    scheme: str
    score: int
    grade: str
    findings: tuple[HeaderFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "scheme": self.scheme,
            "score": self.score,
            "grade": self.grade,
            "summary": {
                "pass": sum(1 for f in self.findings if f.status == "PASS"),
                "warn": sum(1 for f in self.findings if f.status == "WARN"),
                "fail": sum(1 for f in self.findings if f.status == "FAIL"),
            },
            "findings": [asdict(f) for f in self.findings],
        }


def _is_private_or_reserved_ip(raw_ip: str) -> bool:
    addr = ipaddress.ip_address(raw_ip)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def normalize_target_url(raw_url: str, *, allow_private: bool = False) -> str:
    """Validate and normalize an HTTP(S) URL, blocking unsafe schemes and private IPs by default."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string")
    cleaned = raw_url.strip()
    if not cleaned or any(ord(c) < 32 for c in cleaned):
        raise ValueError(f"Invalid URL: {raw_url!r}")

    # Reject non-HTTP(S) schemes even when they omit "://" (e.g., javascript:, data:)
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", cleaned)
    if "://" not in cleaned:
        if scheme_match and not re.match(r"^[a-zA-Z0-9.-]+:\d+(?:/.*)?$", cleaned):
            raise ValueError(
                f"Unsupported URL scheme {scheme_match.group(1)!r}; only http and https are allowed"
            )
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"Unsupported URL scheme {scheme!r}; only http and https are allowed")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"URL is missing a hostname: {raw_url!r}")

    if not allow_private:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise ValueError(f"Private/local target blocked by SSRF guard: {host!r}")
        try:
            if _is_private_or_reserved_ip(host):
                raise ValueError(f"Private/reserved IP target blocked by SSRF guard: {host!r}")
        except ValueError as exc:
            if "SSRF guard" in str(exc):
                raise

    return parsed.geturl()


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_cookies(set_cookie_headers: Sequence[str], *, is_https: bool) -> list[HeaderFinding]:
    """Audit Set-Cookie headers for Secure, HttpOnly, and SameSite flags."""
    findings: list[HeaderFinding] = []
    for raw in set_cookie_headers:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip() or "<unnamed>"
        attrs_lower = {p.lower() for p in parts[1:]}
        samesite_val = None
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite_val = p.split("=", 1)[1].strip().lower()

        issues: list[str] = []
        if is_https and "secure" not in attrs_lower:
            issues.append("missing Secure flag")
        if "httponly" not in attrs_lower:
            issues.append("missing HttpOnly flag")
        if samesite_val is None:
            issues.append("missing SameSite attribute")
        elif samesite_val == "none" and "secure" not in attrs_lower:
            issues.append("SameSite=None without Secure")

        if issues:
            findings.append(
                HeaderFinding(
                    category="cookie",
                    name=f"Set-Cookie:{cookie_name}",
                    status="WARN",
                    severity="MEDIUM" if ("missing Secure flag" in issues or "SameSite=None without Secure" in issues) else "LOW",
                    detail=f"Cookie '{cookie_name}': {', '.join(issues)}",
                    recommendation="Set Secure, HttpOnly, and SameSite=Lax (or Strict) on session cookies.",
                )
            )
        else:
            findings.append(
                HeaderFinding(
                    category="cookie",
                    name=f"Set-Cookie:{cookie_name}",
                    status="PASS",
                    severity="INFO",
                    detail=f"Cookie '{cookie_name}' sets recommended security flags.",
                )
            )
    return findings


def audit_headers(
    url: str,
    headers: Mapping[str, str],
    *,
    set_cookie_headers: Sequence[str] = (),
) -> HeaderAuditReport:
    """Audit HTTP response headers and cookies without performing network I/O."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "https").lower()
    is_https = scheme == "https"
    norm = {k.lower(): str(v).strip() for k, v in headers.items()}

    findings: list[HeaderFinding] = []
    score = 100

    # 1. Strict-Transport-Security (HTTPS only)
    hsts = norm.get("strict-transport-security", "")
    if is_https:
        if not hsts:
            score -= 20
            findings.append(
                HeaderFinding(
                    category="header",
                    name="Strict-Transport-Security",
                    status="FAIL",
                    severity="HIGH",
                    detail="HSTS header is missing on HTTPS response.",
                    recommendation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                )
            )
        else:
            match = MAX_AGE_RE.search(hsts)
            max_age = int(match.group(1)) if match else 0
            if max_age < 15552000:
                score -= 10
                findings.append(
                    HeaderFinding(
                        category="header",
                        name="Strict-Transport-Security",
                        status="WARN",
                        severity="MEDIUM",
                        detail=f"HSTS max-age ({max_age}s) is below recommended 15552000s (180 days).",
                        recommendation="Increase HSTS max-age to at least 31536000 (1 year).",
                    )
                )
            else:
                findings.append(
                    HeaderFinding(
                        category="header",
                        name="Strict-Transport-Security",
                        status="PASS",
                        severity="INFO",
                        detail=f"HSTS configured ({hsts}).",
                    )
                )

    # 2. Content-Security-Policy
    csp = norm.get("content-security-policy", "")
    if not csp:
        score -= 25
        findings.append(
            HeaderFinding(
                category="header",
                name="Content-Security-Policy",
                status="FAIL",
                severity="HIGH",
                detail="Content-Security-Policy header is missing.",
                recommendation="Define a restrictive CSP (e.g., \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\").",
            )
        )
    else:
        csp_lower = csp.lower()
        weak_tokens = [tok for tok in ("'unsafe-inline'", "'unsafe-eval'") if tok in csp_lower]
        if weak_tokens:
            score -= 10
            findings.append(
                HeaderFinding(
                    category="header",
                    name="Content-Security-Policy",
                    status="WARN",
                    severity="MEDIUM",
                    detail=f"CSP present but weakens XSS defense with: {', '.join(weak_tokens)}.",
                    recommendation="Replace 'unsafe-inline'/'unsafe-eval' with nonces or hashes.",
                )
            )
        else:
            findings.append(
                HeaderFinding(
                    category="header",
                    name="Content-Security-Policy",
                    status="PASS",
                    severity="INFO",
                    detail="Content-Security-Policy is configured without unsafe inline/eval.",
                )
            )

    # 3. X-Content-Type-Options
    xcto = norm.get("x-content-type-options", "").lower()
    if xcto == "nosniff":
        findings.append(
            HeaderFinding(
                category="header",
                name="X-Content-Type-Options",
                status="PASS",
                severity="INFO",
                detail="X-Content-Type-Options set to nosniff.",
            )
        )
    else:
        score -= 10
        findings.append(
            HeaderFinding(
                category="header",
                name="X-Content-Type-Options",
                status="FAIL",
                severity="MEDIUM",
                detail="X-Content-Type-Options is missing or not set to 'nosniff'.",
                recommendation="Add 'X-Content-Type-Options: nosniff'.",
            )
        )

    # 4. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    xfo = norm.get("x-frame-options", "").upper()
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if xfo in {"DENY", "SAMEORIGIN"} or has_frame_ancestors:
        findings.append(
            HeaderFinding(
                category="header",
                name="X-Frame-Options",
                status="PASS",
                severity="INFO",
                detail="Clickjacking protection present via X-Frame-Options or CSP frame-ancestors.",
            )
        )
    else:
        score -= 10
        findings.append(
            HeaderFinding(
                category="header",
                name="X-Frame-Options",
                status="FAIL",
                severity="MEDIUM",
                detail="Missing clickjacking defense (neither X-Frame-Options nor CSP frame-ancestors).",
                recommendation="Add 'X-Frame-Options: DENY' or CSP 'frame-ancestors \"none\"'.",
            )
        )

    # 5. Referrer-Policy
    ref_pol = norm.get("referrer-policy", "").lower()
    if not ref_pol or "unsafe-url" in ref_pol:
        score -= 10
        findings.append(
            HeaderFinding(
                category="header",
                name="Referrer-Policy",
                status="FAIL" if not ref_pol else "WARN",
                severity="LOW",
                detail="Referrer-Policy is missing or uses unsafe-url.",
                recommendation="Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
            )
        )
    else:
        findings.append(
            HeaderFinding(
                category="header",
                name="Referrer-Policy",
                status="PASS",
                severity="INFO",
                detail=f"Referrer-Policy configured ({ref_pol}).",
            )
        )

    # 6. Permissions-Policy
    if norm.get("permissions-policy"):
        findings.append(
            HeaderFinding(
                category="header",
                name="Permissions-Policy",
                status="PASS",
                severity="INFO",
                detail="Permissions-Policy header is present.",
            )
        )
    else:
        score -= 5
        findings.append(
            HeaderFinding(
                category="header",
                name="Permissions-Policy",
                status="WARN",
                severity="LOW",
                detail="Permissions-Policy header is missing.",
                recommendation="Restrict unused browser features via Permissions-Policy.",
            )
        )

    # 7. Cross-Origin-Opener-Policy & Cross-Origin-Resource-Policy
    for hdr_key, label in (
        ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy"),
        ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy"),
    ):
        if norm.get(hdr_key):
            findings.append(
                HeaderFinding(
                    category="header",
                    name=label,
                    status="PASS",
                    severity="INFO",
                    detail=f"{label} set to {norm[hdr_key]}.",
                )
            )
        else:
            score -= 5
            findings.append(
                HeaderFinding(
                    category="header",
                    name=label,
                    status="WARN",
                    severity="LOW",
                    detail=f"{label} header is missing.",
                    recommendation=f"Set '{label}: same-origin' where compatible.",
                )
            )

    # 8. Information disclosure checks
    for disc in DISCLOSURE_HEADERS:
        val = norm.get(disc, "")
        if val and (disc != "server" or VERSION_RE.search(val)):
            score -= 5
            findings.append(
                HeaderFinding(
                    category="disclosure",
                    name=disc,
                    status="WARN",
                    severity="LOW",
                    detail=f"Header '{disc}' exposes technology/version details: {val!r}",
                    recommendation=f"Strip or minimize the '{disc}' response header.",
                )
            )

    # 9. Cookie security checks
    cookie_list = list(set_cookie_headers)
    if not cookie_list and "set-cookie" in norm:
        cookie_list = [norm["set-cookie"]]
    cookie_findings = audit_cookies(cookie_list, is_https=is_https)
    for cf in cookie_findings:
        if cf.status == "WARN":
            score -= 5
        findings.append(cf)

    clamped = max(0, min(100, score))
    return HeaderAuditReport(
        url=url,
        scheme=scheme,
        score=clamped,
        grade=_score_to_grade(clamped),
        findings=tuple(findings),
    )


def fetch_and_audit(
    raw_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    allow_private: bool = False,
) -> HeaderAuditReport:
    """Fetch HTTP headers from a target URL and run the security header audit."""
    if requests is None:
        raise RuntimeError("requests library is required for live HTTP probing")

    url = normalize_target_url(raw_url, allow_private=allow_private)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not allow_private:
        # Resolve DNS before connecting to block DNS rebinding to private IPs
        for info in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80)):
            ip_str = info[4][0]
            if _is_private_or_reserved_ip(ip_str):
                raise ValueError(f"Resolved IP {ip_str} for {host!r} is private/reserved (SSRF guard)")

    resp = requests.get(
        url,
        headers={"User-Agent": DEFAULT_USER_AGENT},
        timeout=timeout,
        allow_redirects=True,
    )
    cookies_raw: list[str] = []
    if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
        cookies_raw = list(resp.raw.headers.getlist("Set-Cookie"))
    elif "Set-Cookie" in resp.headers:
        cookies_raw = [resp.headers["Set-Cookie"]]

    return audit_headers(resp.url, dict(resp.headers), set_cookie_headers=cookies_raw)


def _atomic_write_json(path: str | Path, payload: dict[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".hdr_audit_", suffix=".json", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit HTTP security headers, cookie flags, and server version disclosure."
    )
    parser.add_argument("-u", "--url", required=True, help="Target HTTP(S) URL or domain")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Request timeout in seconds")
    parser.add_argument("--allow-private", action="store_true", help="Allow localhost/private IP targets")
    parser.add_argument("--json", action="store_true", help="Print JSON output to stdout")
    parser.add_argument("-o", "--output", help="Write JSON report atomically to a file")
    parser.add_argument(
        "--fail-below-grade",
        choices=GRADE_ORDER,
        help="Exit with code 1 if audit grade is below this threshold",
    )
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    try:
        report = fetch_and_audit(
            args.url,
            timeout=args.timeout,
            allow_private=args.allow_private,
        )
    except Exception as exc:
        print(f"[-] Header audit failed: {exc}", file=sys.stderr)
        return 2

    payload = report.to_dict()
    if args.output:
        _atomic_write_json(args.output, payload)

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"=== Security Header Audit: {report.url} ===")
        print(f"Score: {report.score}/100 | Grade: {report.grade}")
        for f in report.findings:
            print(f"[{f.status:<4}] ({f.severity:<6}) {f.name}: {f.detail}")

    if args.fail_below_grade:
        if GRADE_ORDER.index(report.grade) < GRADE_ORDER.index(args.fail_below_grade):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
