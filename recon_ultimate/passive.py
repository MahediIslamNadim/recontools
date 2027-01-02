"""Passive intelligence connectors (crt.sh, Wayback CDX) & subdomain attack-surface prioritizer."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Iterable, Tuple
import urllib.error
import urllib.parse
import urllib.request

from recon_ultimate.scope import is_valid_hostname_or_ip, normalize_host


P0_KEYWORDS = ("admin", "auth", "sso", "login", "vpn", "vault", "k8s", "jenkins", "gitlab", "prod-api", "payment", "billing")
P1_KEYWORDS = ("api", "graphql", "staging", "stage", "dev", "uat", "qa", "internal", "corp", "portal", "dashboard", "db", "test", "beta")

INTERESTING_WAYBACK_RE = re.compile(
    r"(?i)(\.(env|bak|old|sql|zip|tar|gz|log|conf|config|json|xml|yaml|yml|map)(\?|$)"
    r"|/(admin|api|graphql|internal|debug|swagger|backup|config|oauth|sso|upload|webhook))"
)


@dataclass(frozen=True)
class PrioritizedSubdomain:
    hostname: str
    priority: str  # "P0" | "P1" | "P2"
    score: int
    tags: Tuple[str, ...]


@dataclass(frozen=True)
class WaybackSummary:
    total_urls: int
    interesting_urls: Tuple[str, ...]
    parameterized_urls: Tuple[str, ...]


def parse_crtsh_json(raw_json: str, root_domain: str) -> Tuple[str, ...]:
    """Extract unique, normalized subdomains belonging to root_domain from crt.sh JSON."""
    root = normalize_host(root_domain)
    if not root:
        return ()
    try:
        entries = json.loads(raw_json)
    except json.JSONDecodeError:
        return ()
    if not isinstance(entries, list):
        return ()

    found: set[str] = set()
    for row in entries:
        if not isinstance(row, dict):
            continue
        name_val = str(row.get("name_value", ""))
        for line in name_val.splitlines():
            candidate = line.strip().lower().lstrip("*.")
            candidate = normalize_host(candidate)
            if not candidate or not is_valid_hostname_or_ip(candidate):
                continue
            if candidate == root or candidate.endswith("." + root):
                found.add(candidate)
    return tuple(sorted(found))


def fetch_crtsh_subdomains(root_domain: str, *, timeout: float = 8.0) -> Tuple[str, ...]:
    """Query crt.sh Certificate Transparency logs passively (stdlib-only)."""
    root = normalize_host(root_domain)
    if not root:
        return ()
    q = urllib.parse.quote(f"%.{root}", safe="")
    url = f"https://crt.sh/?q={q}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "ReconTools-Ultimate/2.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            raw = resp.read(2_000_000).decode("utf-8", errors="replace")
        return parse_crtsh_json(raw, root)
    except (OSError, urllib.error.URLError):
        return ()


def parse_wayback_cdx(raw_text: str, *, max_results: int = 200) -> WaybackSummary:
    """Parse newline-delimited or JSON CDX Wayback URLs and flag high-value endpoints."""
    urls: list[str] = []
    seen: set[str] = set()

    stripped = raw_text.strip()
    if stripped.startswith("["):
        try:
            rows = json.loads(stripped)
            for row in rows[1:]:
                if isinstance(row, list) and row:
                    u = str(row[0]).strip()
                    if u and u not in seen:
                        seen.add(u)
                        urls.append(u)
        except json.JSONDecodeError:
            pass
    else:
        for line in raw_text.splitlines():
            u = line.strip()
            if u.startswith(("http://", "https://")) and u not in seen:
                seen.add(u)
                urls.append(u)

    interesting: list[str] = []
    parameterized: list[str] = []
    for u in urls:
        if INTERESTING_WAYBACK_RE.search(u) and len(interesting) < max_results:
            interesting.append(u)
        if "?" in u and "=" in u and len(parameterized) < max_results:
            parameterized.append(u)

    return WaybackSummary(
        total_urls=len(urls),
        interesting_urls=tuple(interesting),
        parameterized_urls=tuple(parameterized),
    )


def fetch_wayback_urls(root_domain: str, *, limit: int = 250, timeout: float = 8.0) -> WaybackSummary:
    """Fetch historical URLs from Wayback Machine CDX API passively."""
    root = normalize_host(root_domain)
    if not root:
        return WaybackSummary(0, (), ())
    q = urllib.parse.quote(f"*.{root}/*", safe="")
    url = f"https://web.archive.org/cdx/search/cdx?url={q}&output=json&fl=original&collapse=urlkey&limit={int(limit)}"
    req = urllib.request.Request(url, headers={"User-Agent": "ReconTools-Ultimate/2.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            raw = resp.read(2_000_000).decode("utf-8", errors="replace")
        return parse_wayback_cdx(raw, max_results=limit)
    except (OSError, urllib.error.URLError):
        return WaybackSummary(0, (), ())


def prioritize_subdomains(subdomains: Iterable[str]) -> Tuple[PrioritizedSubdomain, ...]:
    """Rank discovered subdomains by attack-surface sensitivity (P0 > P1 > P2)."""
    results: list[PrioritizedSubdomain] = []
    seen: set[str] = set()

    for raw in subdomains:
        host = normalize_host(raw)
        if not host or host in seen:
            continue
        seen.add(host)

        labels = host.split(".")
        sub_part = ".".join(labels[:-2]) if len(labels) > 2 else ""
        tags: list[str] = []
        score = 10

        for kw in P0_KEYWORDS:
            if kw in sub_part:
                tags.append(f"p0:{kw}")
                score += 40
        for kw in P1_KEYWORDS:
            if kw in sub_part:
                tags.append(f"p1:{kw}")
                score += 20
        if len(labels) >= 4:
            tags.append("deep-subdomain")
            score += 5

        has_p0 = any(t.startswith("p0:") for t in tags)
        if has_p0 or score >= 65:
            prio = "P0"
        elif score >= 30:
            prio = "P1"
        else:
            prio = "P2"

        results.append(PrioritizedSubdomain(hostname=host, priority=prio, score=min(100, score), tags=tuple(sorted(set(tags)))))

    prio_rank = {"P0": 0, "P1": 1, "P2": 2}
    results.sort(key=lambda r: (prio_rank[r.priority], -r.score, r.hostname))
    return tuple(results)
