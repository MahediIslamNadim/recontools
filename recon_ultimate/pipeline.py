"""Unified ReconTools Ultimate pipeline orchestrator and risk-scoring engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import socket
from typing import Any, Mapping, Sequence, Tuple
import urllib.error
import urllib.request

from recon_ultimate.modules import (
    Finding,
    audit_dns_posture,
    audit_http_headers,
    audit_js_bundle,
    audit_tls_metadata,
    audit_web_surface,
    inspect_live_tls,
    scan_ports_concurrent,
)
from recon_ultimate.scope import ScopeGuard

SEVERITY_WEIGHTS: Mapping[str, int] = {
    "CRITICAL": 30,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 3,
    "INFO": 0,
}

SEVERITY_ORDER: Mapping[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


@dataclass(frozen=True)
class ReconReport:
    target: str
    generated_at_utc: str
    mode: str  # "offline-bundle" | "live-scan"
    resolved_ips: Tuple[str, ...]
    findings: Tuple[Finding, ...]
    risk_score: int  # 0 (best) to 100 (worst)
    grade: str  # A+, A, B, C, D, F
    severity_counts: Mapping[str, int]


def compute_risk_score(findings: Sequence[Finding]) -> Tuple[int, str, dict[str, int]]:
    """Compute bounded 0-100 risk score, letter grade, and severity breakdown."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    raw_score = 0
    for f in findings:
        sev = f.severity.upper()
        if sev in counts:
            counts[sev] += 1
        raw_score += SEVERITY_WEIGHTS.get(sev, 0)

    score = min(100, raw_score)
    if score == 0:
        grade = "A+"
    elif score <= 10:
        grade = "A"
    elif score <= 25:
        grade = "B"
    elif score <= 45:
        grade = "C"
    elif score <= 70:
        grade = "D"
    else:
        grade = "F"
    return score, grade, counts


def _sort_and_dedupe(findings: Sequence[Finding]) -> Tuple[Finding, ...]:
    seen: set[Tuple[str, str, str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.pillar, f.severity, f.title, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.pillar, x.title))
    return tuple(unique)


def run_offline_bundle_audit(bundle: Mapping[str, Any], *, now_utc: datetime | None = None) -> ReconReport:
    """Run all 6 posture pillars offline against a captured JSON artifact bundle."""
    target = str(bundle.get("target", "unknown-target"))
    ref_now = now_utc or datetime.now(timezone.utc)
    findings: list[Finding] = []

    dns_data = bundle.get("dns") or {}
    if dns_data:
        findings.extend(
            audit_dns_posture(
                target,
                txt_records=dns_data.get("txt", ()),
                caa_records=dns_data.get("caa", ()),
                cname_targets=dns_data.get("cnames") or {},
            )
        )

    tls_data = bundle.get("tls") or {}
    if tls_data and tls_data.get("not_after_utc"):
        raw_exp = str(tls_data["not_after_utc"])
        iso_exp = raw_exp[:-1] + "+00:00" if raw_exp.endswith("Z") else raw_exp
        exp_dt = datetime.fromisoformat(iso_exp)
        findings.extend(
            audit_tls_metadata(
                target,
                tls_version=str(tls_data.get("version", "TLSv1.3")),
                not_after_utc=exp_dt,
                san_hosts=tls_data.get("sans", ()),
                now_utc=ref_now,
            )
        )

    http_data = bundle.get("http") or {}
    if http_data:
        findings.extend(
            audit_http_headers(
                str(http_data.get("url", f"https://{target}/")),
                http_data.get("headers") or {},
                set_cookies=http_data.get("set_cookies", ()),
            )
        )

    surface_data = bundle.get("surface") or {}
    if surface_data:
        findings.extend(
            audit_web_surface(
                robots_txt=str(surface_data.get("robots_txt", "")),
                sitemap_xml=str(surface_data.get("sitemap_xml", "")),
                security_txt=str(surface_data.get("security_txt", "")),
                now_utc=ref_now,
            )
        )

    for js_item in bundle.get("js_bundles") or ():
        name = str(js_item.get("name", "bundle.js"))
        content = str(js_item.get("content", ""))
        findings.extend(audit_js_bundle(name, content))

    ordered = _sort_and_dedupe(findings)
    score, grade, counts = compute_risk_score(ordered)
    ips = tuple(str(ip) for ip in (bundle.get("resolved_ips") or ()))

    return ReconReport(
        target=target,
        generated_at_utc=ref_now.isoformat(),
        mode="offline-bundle",
        resolved_ips=ips,
        findings=ordered,
        risk_score=score,
        grade=grade,
        severity_counts=counts,
    )


def _safe_http_get(url: str, timeout: float = 5.0) -> Tuple[dict[str, str], list[str], str]:
    req = urllib.request.Request(url, headers={"User-Agent": "ReconTools-Ultimate/2.0 (Authorized Security Audit)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 (URL scheme validated)
        headers = {k: v for k, v in resp.headers.items()}
        cookies = resp.headers.get_all("Set-Cookie") or []
        body = resp.read(256_000).decode("utf-8", errors="replace")
        return headers, list(cookies), body


def run_live_recon(
    raw_target: str,
    *,
    scope_guard: ScopeGuard | None = None,
    ports: Sequence[int] = (80, 443, 22, 8080, 8443),
    timeout: float = 4.0,
) -> ReconReport:
    """Run authorized live passive/light-active recon against a single in-scope target."""
    guard = scope_guard or ScopeGuard()
    decision = guard.evaluate(raw_target)
    if not decision.in_scope:
        raise PermissionError(f"Target '{raw_target}' rejected by ScopeGuard: {decision.reason}")

    host = decision.normalized_host
    findings: list[Finding] = []
    resolved_ips: list[str] = []

    try:
        infos = socket.getaddrinfo(host, None)
        resolved_ips = sorted({str(info[4][0]) for info in infos})
    except OSError as exc:
        findings.append(
            Finding(
                pillar="DNS",
                severity="INFO",
                title="DNS resolution failed",
                evidence=f"{host}: {exc}",
                remediation="Verify domain spelling and network DNS connectivity.",
            )
        )

    # TLS inspection
    try:
        findings.extend(inspect_live_tls(host, port=443, timeout=timeout))
    except OSError:
        pass

    # HTTP headers + surface files
    base_url = f"https://{host}"
    try:
        hdrs, cookies, _ = _safe_http_get(base_url + "/", timeout=timeout)
        findings.extend(audit_http_headers(base_url + "/", hdrs, set_cookies=cookies))
    except (OSError, urllib.error.URLError):
        pass

    robots_txt = ""
    security_txt = ""
    for path, slot in (("/robots.txt", "robots"), ("/.well-known/security.txt", "security")):
        try:
            _, _, body = _safe_http_get(base_url + path, timeout=timeout)
            if slot == "robots":
                robots_txt = body
            else:
                security_txt = body
        except (OSError, urllib.error.URLError):
            pass

    if robots_txt or security_txt:
        findings.extend(audit_web_surface(robots_txt=robots_txt, security_txt=security_txt))

    if ports:
        findings.extend(scan_ports_concurrent(host, ports, timeout=min(timeout, 2.0)))

    ordered = _sort_and_dedupe(findings)
    score, grade, counts = compute_risk_score(ordered)
    return ReconReport(
        target=host,
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        mode="live-scan",
        resolved_ips=tuple(resolved_ips),
        findings=ordered,
        risk_score=score,
        grade=grade,
        severity_counts=counts,
    )
