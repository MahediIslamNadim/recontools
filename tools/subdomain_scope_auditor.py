"""Offline Subdomain Scope Auditor & Target Prioritizer for ReconTools.

Normalizes raw subdomain lists from passive/active recon tools (subfinder, amass,
crt.sh, etc.), filters strictly against bug-bounty scope rules (exact hosts,
wildcards like `*.example.com`, and exclusions like `!blog.example.com`),
detects invalid/wildcard noise, tags high-value attack-surface keywords, and
exports JSON or Markdown reports — 100% offline with zero network calls.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

HIGH_VALUE_KEYWORDS: Tuple[Tuple[str, str], ...] = (
    ("admin", "admin_panel"),
    ("api", "api"),
    ("auth", "auth_sso"),
    ("sso", "auth_sso"),
    ("login", "auth_sso"),
    ("oauth", "auth_sso"),
    ("staging", "non_prod"),
    ("stage", "non_prod"),
    ("dev", "non_prod"),
    ("uat", "non_prod"),
    ("test", "non_prod"),
    ("beta", "non_prod"),
    ("vpn", "remote_access"),
    ("bastion", "remote_access"),
    ("jenkins", "cicd"),
    ("gitlab", "cicd"),
    ("ci", "cicd"),
    ("grafana", "observability"),
    ("kibana", "observability"),
    ("prometheus", "observability"),
    ("internal", "internal"),
    ("corp", "internal"),
    ("graphql", "api"),
    ("swagger", "api_docs"),
)


def normalize_hostname(raw: str) -> Optional[str]:
    """Normalize a raw domain/URL entry to a lowercase hostname, or None if invalid."""
    text = (raw or "").strip()
    if not text or text.startswith("#"):
        return None

    # Handle wildcard prefix cleanly during normalization
    has_wildcard = text.startswith("*.")
    candidate = text[2:] if has_wildcard else text

    # Strip URL scheme/path/port if present
    if "://" in candidate:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
    else:
        parsed = urlparse(f"http://{candidate}")
        host = parsed.hostname or candidate.split("/")[0].split(":")[0]

    host = host.strip(".").lower()
    if not host or len(host) > 253 or "." not in host:
        return None

    labels = host.split(".")
    if not all(_LABEL_RE.match(lbl) for lbl in labels):
        return None

    return f"*.{host}" if has_wildcard else host


def _matches_rule(hostname: str, rule: str) -> bool:
    """Return True if hostname matches an exact or wildcard (`*.domain`) rule."""
    if rule.startswith("*."):
        suffix = rule[2:]
        return hostname == suffix or hostname.endswith("." + suffix)
    return hostname == rule


def parse_scope_rules(rules: Iterable[str]) -> Tuple[List[str], List[str]]:
    """Split scope rules into (in_scope_patterns, exclusion_patterns)."""
    includes: List[str] = []
    excludes: List[str] = []
    for raw in rules:
        line = (raw or "").strip()
        if not line or line.startswith("#"):
            continue
        is_excl = line.startswith("!")
        body = line[1:].strip() if is_excl else line
        norm = normalize_hostname(body)
        if not norm:
            continue
        if is_excl:
            excludes.append(norm)
        else:
            includes.append(norm)
    return includes, excludes


def classify_tags(hostname: str) -> List[str]:
    """Tag a subdomain with high-value reconnaissance categories."""
    labels = hostname.split(".")
    # Check subdomain labels only (exclude apex TLD)
    sub_labels = labels[:-2] if len(labels) > 2 else labels[:1]
    tags: List[str] = []
    for lbl in sub_labels:
        tokens = set(lbl.split("-")) | {lbl}
        for kw, category in HIGH_VALUE_KEYWORDS:
            if kw in tokens and category not in tags:
                tags.append(category)
    return tags


@dataclass
class HostFinding:
    host: str
    tags: List[str] = field(default_factory=list)
    priority: str = "low"


@dataclass
class ScopeAuditReport:
    total_raw_lines: int
    unique_valid_hosts: int
    invalid_or_wildcard_skipped: int
    in_scope_count: int
    out_of_scope_count: int
    excluded_count: int
    high_priority_hosts: List[HostFinding]
    in_scope_hosts: List[HostFinding]
    out_of_scope_hosts: List[str]
    excluded_hosts: List[str]

    def to_dict(self) -> dict:
        return asdict(self)

    def to_markdown(self) -> str:
        lines = [
            "# Subdomain Scope Audit Report",
            "",
            f"- **Raw lines scanned:** {self.total_raw_lines}",
            f"- **Unique valid hosts:** {self.unique_valid_hosts}",
            f"- **Invalid / wildcard noise skipped:** {self.invalid_or_wildcard_skipped}",
            f"- **In-scope:** {self.in_scope_count} (High priority: {len(self.high_priority_hosts)})",
            f"- **Out-of-scope:** {self.out_of_scope_count}",
            f"- **Explicitly excluded:** {self.excluded_count}",
            "",
        ]
        if self.high_priority_hosts:
            lines.append("## High-Priority In-Scope Targets")
            lines.append("")
            for item in self.high_priority_hosts:
                tag_str = ", ".join(item.tags)
                lines.append(f"- `{item.host}` — {tag_str}")
            lines.append("")
        if self.out_of_scope_hosts:
            lines.append("## Filtered Out-of-Scope Hosts")
            lines.append("")
            for host in self.out_of_scope_hosts[:25]:
                lines.append(f"- `{host}`")
            if len(self.out_of_scope_hosts) > 25:
                lines.append(f"- ... and {len(self.out_of_scope_hosts) - 25} more")
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def audit_subdomains(
    raw_entries: Sequence[str],
    scope_rules: Sequence[str],
) -> ScopeAuditReport:
    """Audit raw subdomain entries strictly against scope rules."""
    includes, excludes = parse_scope_rules(scope_rules)
    seen = set()
    invalid_or_wildcard = 0
    in_scope: List[HostFinding] = []
    high_priority: List[HostFinding] = []
    out_of_scope: List[str] = []
    excluded: List[str] = []

    for entry in raw_entries:
        stripped = (entry or "").strip()
        if not stripped or stripped.startswith("#"):
            continue
        norm = normalize_hostname(stripped)
        if not norm or norm.startswith("*."):
            invalid_or_wildcard += 1
            continue
        if norm in seen:
            continue
        seen.add(norm)

        if any(_matches_rule(norm, ex) for ex in excludes):
            excluded.append(norm)
            continue

        if includes and not any(_matches_rule(norm, inc) for inc in includes):
            out_of_scope.append(norm)
            continue

        tags = classify_tags(norm)
        priority = "high" if any(t in {"admin_panel", "auth_sso", "remote_access", "cicd", "internal"} for t in tags) else ("medium" if tags else "low")
        finding = HostFinding(host=norm, tags=tags, priority=priority)
        in_scope.append(finding)
        if priority == "high":
            high_priority.append(finding)

    in_scope.sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f.priority], f.host))
    high_priority.sort(key=lambda f: f.host)
    out_of_scope.sort()
    excluded.sort()

    return ScopeAuditReport(
        total_raw_lines=len(raw_entries),
        unique_valid_hosts=len(seen),
        invalid_or_wildcard_skipped=invalid_or_wildcard,
        in_scope_count=len(in_scope),
        out_of_scope_count=len(out_of_scope),
        excluded_count=len(excluded),
        high_priority_hosts=high_priority,
        in_scope_hosts=in_scope,
        out_of_scope_hosts=out_of_scope,
        excluded_hosts=excluded,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Offline subdomain scope auditor & target prioritizer")
    parser.add_argument("-i", "--input", required=True, help="Path to file with raw subdomains/URLs (one per line)")
    parser.add_argument("-s", "--scope", required=True, help="Path to scope rules file (*.example.com, !excl.example.com)")
    parser.add_argument("-f", "--format", choices=("json", "markdown"), default="markdown", help="Output report format")
    parser.add_argument("-o", "--output", help="Optional path to save the report")
    args = parser.parse_args(argv)

    raw_lines = Path(args.input).read_text(encoding="utf-8").splitlines()
    scope_lines = Path(args.scope).read_text(encoding="utf-8").splitlines()
    report = audit_subdomains(raw_lines, scope_lines)

    rendered = json.dumps(report.to_dict(), indent=2) if args.format == "json" else report.to_markdown()
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
