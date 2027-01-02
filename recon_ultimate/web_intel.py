"""CORS policy auditor, technology stack fingerprinter, and URL parameter surface classifier."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Mapping, Sequence, Tuple
from urllib.parse import parse_qs, urlparse

from recon_ultimate.modules import Finding


@dataclass(frozen=True)
class TechFingerprint:
    name: str
    category: str
    evidence: str


@dataclass(frozen=True)
class ParameterSurface:
    category: str  # "REDIRECT_SSRF" | "IDOR_OBJECT_REF" | "FILE_PATH" | "DEBUG_AUTH"
    parameter: str
    sample_url: str


PARAM_CATEGORIES: Mapping[str, Tuple[str, ...]] = {
    "REDIRECT_SSRF": ("url", "uri", "next", "redirect", "redirect_uri", "return", "return_url", "dest", "destination", "callback", "webhook", "fetch", "proxy"),
    "IDOR_OBJECT_REF": ("id", "uid", "user_id", "account_id", "order_id", "invoice_id", "profile_id", "org_id", "tenant_id", "doc_id"),
    "FILE_PATH": ("file", "filename", "path", "filepath", "template", "view", "page", "doc", "download", "export"),
    "DEBUG_AUTH": ("debug", "admin", "role", "token", "key", "api_key", "auth", "impersonate", "test"),
}


def audit_cors_headers(
    url: str,
    headers: Mapping[str, str],
    *,
    test_origin: str = "https://untrusted-audit.example",
) -> Tuple[Finding, ...]:
    """Audit HTTP CORS response headers for misconfigurations."""
    lower = {k.lower(): v.strip() for k, v in headers.items()}
    acao = lower.get("access-control-allow-origin", "")
    acac = lower.get("access-control-allow-credentials", "").lower()
    if not acao:
        return ()

    findings: list[Finding] = []
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                pillar="CORS",
                severity="CRITICAL",
                title="Wildcard CORS combined with Allow-Credentials",
                evidence=f"{url} | ACAO: * with ACAC: true",
                remediation="Restrict Access-Control-Allow-Origin to an explicit trusted allowlist.",
            )
        )
    elif acao.lower() == "null" and acac == "true":
        findings.append(
            Finding(
                pillar="CORS",
                severity="HIGH",
                title="CORS trusts 'null' origin with credentials",
                evidence=f"{url} | ACAO: null with ACAC: true",
                remediation="Never allow 'null' origin with Access-Control-Allow-Credentials: true.",
            )
        )
    elif acao.lower() == test_origin.lower():
        sev = "CRITICAL" if acac == "true" else "HIGH"
        findings.append(
            Finding(
                pillar="CORS",
                severity=sev,
                title="Arbitrary Origin reflected in Access-Control-Allow-Origin",
                evidence=f"{url} | Reflected ACAO: {acao} (ACAC={acac or 'false'})",
                remediation="Validate Origin against a strict exact-match allowlist before reflecting.",
            )
        )
    return tuple(findings)


def fingerprint_tech_stack(
    headers: Mapping[str, str],
    *,
    html_body: str = "",
    set_cookies: Sequence[str] = (),
) -> Tuple[TechFingerprint, ...]:
    """Identify web frameworks, CDNs, WAFs, and runtimes from headers, cookies, and HTML."""
    lower = {k.lower(): v for k, v in headers.items()}
    cookie_blob = " ".join(set_cookies).lower()
    body_low = html_body[:100_000].lower()
    found: dict[str, TechFingerprint] = {}

    def add(name: str, category: str, ev: str) -> None:
        if name not in found:
            found[name] = TechFingerprint(name=name, category=category, evidence=ev)

    if "cf-ray" in lower or "cloudflare" in lower.get("server", "").lower():
        add("Cloudflare", "CDN/WAF", "cf-ray / server header")
    if "x-amz-cf-id" in lower or "cloudfront" in lower.get("via", "").lower():
        add("AWS CloudFront", "CDN", "x-amz-cf-id / via header")
    if "x-vercel-id" in lower:
        add("Vercel", "Hosting/Edge", "x-vercel-id header")
    if "x-nf-request-id" in lower:
        add("Netlify", "Hosting/Edge", "x-nf-request-id header")
    if "nginx" in lower.get("server", "").lower():
        add("Nginx", "Web Server", f"server: {lower['server']}")
    if "apache" in lower.get("server", "").lower():
        add("Apache HTTPD", "Web Server", f"server: {lower['server']}")

    xpb = lower.get("x-powered-by", "").lower()
    if "express" in xpb:
        add("Express.js", "Backend", f"x-powered-by: {lower['x-powered-by']}")
    if "php" in xpb or "phpsessid" in cookie_blob:
        add("PHP", "Runtime", "x-powered-by / PHPSESSID")
    if "asp.net" in xpb or "x-aspnet-version" in lower or "asp.net_sessionid" in cookie_blob:
        add("ASP.NET", "Backend", "ASP.NET header/cookie")
    if "next.js" in xpb or "/_next/static" in body_low or "__next_data__" in body_low:
        add("Next.js", "Frontend Framework", "x-powered-by / _next assets")
    if "/_nuxt/" in body_low or "__nuxt__" in body_low:
        add("Nuxt.js", "Frontend Framework", "_nuxt assets")
    if "wp-content/" in body_low or "wp-includes/" in body_low:
        add("WordPress", "CMS", "wp-content/wp-includes markup")
    if "csrftoken" in cookie_blob and "sessionid" in cookie_blob:
        add("Django", "Backend", "csrftoken + sessionid cookies")
    if "laravel_session" in cookie_blob or "xsrf-token" in cookie_blob:
        add("Laravel", "Backend", "laravel_session / XSRF-TOKEN cookie")
    if re.search(r"graphql|__typename", body_low):
        add("GraphQL", "API", "GraphQL markers in response")

    return tuple(sorted(found.values(), key=lambda t: (t.category, t.name)))


def classify_url_parameters(urls: Iterable[str]) -> Tuple[ParameterSurface, ...]:
    """Classify query parameters across harvested URLs for prioritized authorized review."""
    seen: set[Tuple[str, str]] = set()
    surfaces: list[ParameterSurface] = []

    for u in urls:
        parsed = urlparse(u)
        if not parsed.query:
            continue
        params = parse_qs(parsed.query, keep_blank_values=True)
        for p_name in params:
            pl = p_name.lower()
            for cat, names in PARAM_CATEGORIES.items():
                if pl in names and (cat, pl) not in seen:
                    seen.add((cat, pl))
                    surfaces.append(ParameterSurface(category=cat, parameter=p_name, sample_url=u))
                    break

    surfaces.sort(key=lambda s: (s.category, s.parameter))
    return tuple(surfaces)
