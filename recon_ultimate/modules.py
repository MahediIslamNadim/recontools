"""Six-pillar modular reconnaissance & security posture auditing modules (stdlib-only)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re
import socket
import ssl
from typing import Iterable, Mapping, Sequence, Tuple
from urllib.parse import urlparse
import xml.etree.ElementTree as ET


@dataclass(frozen=True)
class Finding:
    pillar: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    title: str
    evidence: str
    remediation: str


# Subdomain takeover dangling CNAME fingerprints (defensive check)
TAKEOVER_FINGERPRINTS: Tuple[Tuple[str, str], ...] = (
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("s3.amazonaws.com", "AWS S3"),
    ("s3-website", "AWS S3 Static Website"),
    ("azurewebsites.net", "Azure App Service"),
    ("cloudapp.net", "Azure CloudApp"),
    ("fastly.net", "Fastly"),
    ("myshopify.com", "Shopify"),
    ("ghost.io", "Ghost"),
    ("netlify.app", "Netlify"),
)

# Redacted secret patterns for JS bundle auditing
SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("OpenAI / Stripe Secret Key", re.compile(r"\bsk-(?:live-|proj-)?[A-Za-z0-9]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
)

ENDPOINT_RE = re.compile(
    r"""["'`](\/(?:api|v[1-9]|graphql|admin|internal|auth|oauth|webhook)[A-Za-z0-9_\-\/\.\{\}:?]*)["'`]"""
)
SOURCEMAP_RE = re.compile(r"//#\s*sourceMappingURL=([^\s]+)")

SENSITIVE_PATH_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("HIGH", "Exposed .env or secrets file", re.compile(r"(?i)(^|/)\.env(\.|$)|secrets?\b|credentials?\b")),
    ("HIGH", "Exposed VCS metadata (.git/.svn)", re.compile(r"(?i)(^|/)\.(git|svn|hg)(/|$)")),
    ("HIGH", "Backup/DB dump path", re.compile(r"(?i)(backup|dump|\.sql|phpmyadmin|adminer)")),
    ("HIGH", "Debug/Actuator/Metrics endpoint", re.compile(r"(?i)(actuator|debug|phpinfo|metrics|swagger|graphql)")),
    ("MEDIUM", "Admin/Portal path", re.compile(r"(?i)(^|/)(admin|wp-admin|cpanel|dashboard|portal)(/|$)")),
    ("MEDIUM", "Staging/Internal/Dev path", re.compile(r"(?i)(^|/)(internal|staging|dev|test|private)(/|$)")),
)

COMMON_SERVICE_PORTS: Mapping[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def redact_secret(raw: str) -> str:
    """Mask the middle of a detected secret so reports never leak raw credentials."""
    if len(raw) <= 8:
        return "*" * len(raw)
    return f"{raw[:4]}...{raw[-4:]}"


# --- Pillar 1: DNS & Mail Security Posture + Dangling CNAME Check ---
def audit_dns_posture(
    domain: str,
    *,
    txt_records: Sequence[str] = (),
    caa_records: Sequence[str] = (),
    cname_targets: Mapping[str, str] | None = None,
) -> Tuple[Finding, ...]:
    findings: list[Finding] = []
    txts = [t.strip() for t in txt_records]

    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    dmarc = [t for t in txts if t.lower().startswith("v=dmarc1")]

    if not spf:
        findings.append(
            Finding(
                pillar="DNS",
                severity="MEDIUM",
                title="Missing SPF record",
                evidence=f"No v=spf1 TXT record found for {domain}",
                remediation="Publish a strict SPF TXT record ending in -all or ~all.",
            )
        )
    elif any("+all" in rec.lower() for rec in spf):
        findings.append(
            Finding(
                pillar="DNS",
                severity="HIGH",
                title="Permissive SPF (+all) allows global spoofing",
                evidence=spf[0],
                remediation="Replace +all with -all to reject unauthorized senders.",
            )
        )

    if not dmarc:
        findings.append(
            Finding(
                pillar="DNS",
                severity="MEDIUM",
                title="Missing DMARC policy",
                evidence=f"No v=DMARC1 record found for {domain}",
                remediation="Publish _dmarc TXT record with p=quarantine or p=reject.",
            )
        )
    elif any("p=none" in rec.lower() for rec in dmarc):
        findings.append(
            Finding(
                pillar="DNS",
                severity="LOW",
                title="DMARC is in monitor-only mode (p=none)",
                evidence=dmarc[0],
                remediation="Transition DMARC policy to p=quarantine or p=reject after monitoring.",
            )
        )

    if not caa_records:
        findings.append(
            Finding(
                pillar="DNS",
                severity="LOW",
                title="Missing CAA record",
                evidence=f"No CAA record restricts certificate authorities for {domain}",
                remediation="Add DNS CAA records specifying authorized CAs (e.g., letsencrypt.org).",
            )
        )

    if cname_targets:
        for sub, target in cname_targets.items():
            t_low = target.lower().rstrip(".")
            for suffix, provider in TAKEOVER_FINGERPRINTS:
                if t_low.endswith(suffix):
                    findings.append(
                        Finding(
                            pillar="DNS",
                            severity="HIGH",
                            title=f"Potential subdomain takeover candidate ({provider})",
                            evidence=f"{sub} CNAME -> {target}",
                            remediation=f"Verify {provider} resource is claimed or remove the stale CNAME record.",
                        )
                    )
                    break

    return tuple(findings)


# --- Pillar 2: TLS Certificate & Protocol Posture ---
def audit_tls_metadata(
    host: str,
    *,
    tls_version: str,
    not_after_utc: datetime,
    san_hosts: Sequence[str] = (),
    now_utc: datetime | None = None,
) -> Tuple[Finding, ...]:
    findings: list[Finding] = []
    ref = now_utc or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    exp = not_after_utc if not_after_utc.tzinfo else not_after_utc.replace(tzinfo=timezone.utc)

    ver = tls_version.upper()
    if ver in ("TLSV1", "TLSV1.0", "TLSV1.1", "SSLV3", "SSLV2"):
        findings.append(
            Finding(
                pillar="TLS",
                severity="HIGH",
                title=f"Deprecated TLS protocol negotiated ({tls_version})",
                evidence=f"{host} negotiated {tls_version}",
                remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ with AEAD cipher suites.",
            )
        )

    days_left = (exp - ref).days
    if exp <= ref:
        findings.append(
            Finding(
                pillar="TLS",
                severity="CRITICAL",
                title="TLS certificate is expired",
                evidence=f"{host} certificate expired on {exp.isoformat()}",
                remediation="Renew and deploy a valid TLS certificate immediately.",
            )
        )
    elif days_left <= 14:
        findings.append(
            Finding(
                pillar="TLS",
                severity="MEDIUM",
                title="TLS certificate expiring soon",
                evidence=f"{host} certificate expires in {days_left} days ({exp.isoformat()})",
                remediation="Automate certificate renewal (e.g., ACME/Certbot) before expiry.",
            )
        )

    if san_hosts:
        findings.append(
            Finding(
                pillar="TLS",
                severity="INFO",
                title=f"Discovered {len(san_hosts)} Subject Alternative Name(s)",
                evidence=", ".join(san_hosts[:10]),
                remediation="Review SAN entries to ensure no unintended internal hostnames are exposed.",
            )
        )

    return tuple(findings)


def inspect_live_tls(host: str, port: int = 443, timeout: float = 4.0) -> Tuple[Finding, ...]:
    """Perform a safe live TLS handshake to inspect certificate expiry, version, and SANs."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or {}
            version = ssock.version() or "UNKNOWN"
            not_after_str = cert.get("notAfter", "")
            sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
            not_after_dt = (
                datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                if not_after_str
                else datetime.now(timezone.utc) + timedelta(days=90)
            )
            return audit_tls_metadata(host, tls_version=version, not_after_utc=not_after_dt, san_hosts=sans)


# --- Pillar 3: HTTP Security Headers, Cookies & Tech Disclosure ---
def audit_http_headers(
    url: str,
    headers: Mapping[str, str],
    set_cookies: Sequence[str] = (),
) -> Tuple[Finding, ...]:
    findings: list[Finding] = []
    lower = {k.lower(): v.strip() for k, v in headers.items()}

    required = (
        ("strict-transport-security", "MEDIUM", "Missing HSTS header", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."),
        ("content-security-policy", "MEDIUM", "Missing Content-Security-Policy (CSP)", "Define a strict CSP to mitigate XSS and data injection."),
        ("x-content-type-options", "LOW", "Missing X-Content-Type-Options", "Set X-Content-Type-Options: nosniff."),
        ("x-frame-options", "LOW", "Missing Clickjacking protection (X-Frame-Options)", "Set X-Frame-Options: DENY or CSP frame-ancestors."),
        ("referrer-policy", "LOW", "Missing Referrer-Policy", "Set Referrer-Policy: strict-origin-when-cross-origin."),
    )
    for key, sev, title, rem in required:
        if key not in lower:
            findings.append(Finding(pillar="HTTP", severity=sev, title=title, evidence=url, remediation=rem))

    for leak_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if leak_hdr in lower and any(ch.isdigit() for ch in lower[leak_hdr]):
            findings.append(
                Finding(
                    pillar="HTTP",
                    severity="LOW",
                    title=f"Technology version disclosed via {leak_hdr}",
                    evidence=f"{leak_hdr}: {lower[leak_hdr]}",
                    remediation=f"Strip or generalize the {leak_hdr} response header.",
                )
            )

    for cookie in set_cookies:
        c_low = cookie.lower()
        name = cookie.split("=", 1)[0].strip()
        missing_flags = []
        if "httponly" not in c_low:
            missing_flags.append("HttpOnly")
        if "secure" not in c_low:
            missing_flags.append("Secure")
        if "samesite" not in c_low:
            missing_flags.append("SameSite")
        if missing_flags:
            findings.append(
                Finding(
                    pillar="HTTP",
                    severity="MEDIUM",
                    title=f"Cookie '{name}' missing security flags",
                    evidence=f"Missing: {', '.join(missing_flags)}",
                    remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                )
            )

    return tuple(findings)


# --- Pillar 4: Web Disclosure Surface (robots.txt, sitemap.xml, security.txt) ---
def audit_web_surface(
    *,
    robots_txt: str = "",
    sitemap_xml: str = "",
    security_txt: str = "",
    now_utc: datetime | None = None,
) -> Tuple[Finding, ...]:
    findings: list[Finding] = []
    paths_to_check: list[str] = []

    if robots_txt:
        for raw in robots_txt.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.lower().startswith("disallow:"):
                val = line.split(":", 1)[1].strip()
                if val:
                    paths_to_check.append(val)

    if sitemap_xml:
        if re.search(r"(?i)<!\s*(DOCTYPE|ENTITY)\b", sitemap_xml):
            findings.append(
                Finding(
                    pillar="SURFACE",
                    severity="HIGH",
                    title="Sitemap XML contains DOCTYPE/ENTITY (XXE risk)",
                    evidence="Blocked unsafe XML declaration during offline audit",
                    remediation="Strip DOCTYPE/ENTITY declarations from sitemap generation.",
                )
            )
        else:
            try:
                root = ET.fromstring(sitemap_xml)
                for elem in root.iter():
                    if elem.tag.rsplit("}", 1)[-1].lower() == "loc" and elem.text:
                        parsed = urlparse(elem.text.strip())
                        if parsed.path:
                            paths_to_check.append(parsed.path)
            except ET.ParseError:
                findings.append(
                    Finding(
                        pillar="SURFACE",
                        severity="LOW",
                        title="Malformed sitemap.xml",
                        evidence="XML parse error in sitemap.xml",
                        remediation="Fix XML syntax in sitemap.xml.",
                    )
                )

    seen_paths: set[str] = set()
    for p in paths_to_check:
        if p in seen_paths:
            continue
        seen_paths.add(p)
        for sev, reason, pat in SENSITIVE_PATH_PATTERNS:
            if pat.search(p):
                findings.append(
                    Finding(
                        pillar="SURFACE",
                        severity=sev,
                        title=f"Disclosed sensitive path: {reason}",
                        evidence=p,
                        remediation="Ensure sensitive endpoints require authentication and are not leaked publicly.",
                    )
                )
                break

    if security_txt:
        ref = now_utc or datetime.now(timezone.utc)
        has_contact = False
        expires_val = None
        for raw in security_txt.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            if kl == "contact":
                has_contact = True
            elif kl == "expires":
                expires_val = v.strip()
        if not has_contact:
            findings.append(
                Finding(
                    pillar="SURFACE",
                    severity="LOW",
                    title="RFC 9116 security.txt missing Contact field",
                    evidence="No Contact: line found",
                    remediation="Add a valid Contact: mailto: or https:// URI.",
                )
            )
        if expires_val:
            try:
                iso = expires_val[:-1] + "+00:00" if expires_val.endswith("Z") else expires_val
                exp_dt = datetime.fromisoformat(iso)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt <= ref:
                    findings.append(
                        Finding(
                            pillar="SURFACE",
                            severity="LOW",
                            title="RFC 9116 security.txt is expired",
                            evidence=f"Expires: {expires_val}",
                            remediation="Refresh the Expires timestamp in /.well-known/security.txt.",
                        )
                    )
            except ValueError:
                findings.append(
                    Finding(
                        pillar="SURFACE",
                        severity="LOW",
                        title="Invalid security.txt Expires timestamp",
                        evidence=expires_val,
                        remediation="Use ISO-8601 UTC format (e.g., 2028-01-01T00:00:00Z).",
                    )
                )

    return tuple(findings)


# --- Pillar 5: JS Bundle Endpoint, Source-Map & Redacted Secret Scanner ---
def audit_js_bundle(source_name: str, js_content: str) -> Tuple[Finding, ...]:
    findings: list[Finding] = []

    for label, pat in SECRET_PATTERNS:
        for match in pat.finditer(js_content):
            findings.append(
                Finding(
                    pillar="JS_AUDIT",
                    severity="CRITICAL",
                    title=f"Potential hardcoded {label} in JS bundle",
                    evidence=f"{source_name}: {redact_secret(match.group(0))}",
                    remediation="Revoke and rotate the exposed key immediately; move secrets server-side.",
                )
            )

    for sm in SOURCEMAP_RE.findall(js_content):
        findings.append(
            Finding(
                pillar="JS_AUDIT",
                severity="LOW",
                title="Public JavaScript sourceMap reference exposed",
                evidence=f"{source_name} -> {sm}",
                remediation="Disable public .map uploads in production builds.",
            )
        )

    endpoints = sorted(set(ENDPOINT_RE.findall(js_content)))
    if endpoints:
        findings.append(
            Finding(
                pillar="JS_AUDIT",
                severity="INFO",
                title=f"Extracted {len(endpoints)} API/internal route(s) from JS",
                evidence=", ".join(endpoints[:10]),
                remediation="Verify every discovered API route enforces authentication and authorization.",
            )
        )

    return tuple(findings)


# --- Pillar 6: Concurrent Safe TCP Port & Banner Recon ---
def _probe_port(host: str, port: int, timeout: float) -> Tuple[int, str] | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = ""
            try:
                if port in (80, 8080):
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore"))
                data = sock.recv(128)
                banner = data.decode("utf-8", errors="replace").splitlines()[0].strip() if data else ""
            except OSError:
                banner = ""
            return port, banner
    except OSError:
        return None


def scan_ports_concurrent(
    host: str,
    ports: Iterable[int],
    *,
    timeout: float = 1.5,
    max_workers: int = 16,
) -> Tuple[Finding, ...]:
    """Safely probe TCP ports with bounded concurrency and report open services."""
    port_list = [p for p in ports if 1 <= int(p) <= 65535]
    if not port_list:
        return ()

    workers = max(1, min(int(max_workers), len(port_list), 64))
    open_results: list[Tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_probe_port, host, p, timeout) for p in port_list]
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                open_results.append(res)

    open_results.sort(key=lambda x: x[0])
    findings: list[Finding] = []
    risky_ports = {21, 23, 445, 3306, 3389, 5432, 6379}
    for port, banner in open_results:
        svc = COMMON_SERVICE_PORTS.get(port, "TCP")
        sev = "HIGH" if port in risky_ports else "INFO"
        ev = f"{host}:{port} ({svc})" + (f" | banner: {banner[:80]}" if banner else "")
        rem = (
            f"Restrict {svc} port {port} to VPN/private firewall allowlist."
            if sev == "HIGH"
            else f"Verify {svc} port {port} is intentionally exposed."
        )
        findings.append(
            Finding(
                pillar="PORTS",
                severity=sev,
                title=f"Open TCP port {port} ({svc})",
                evidence=ev,
                remediation=rem,
            )
        )
    return tuple(findings)
