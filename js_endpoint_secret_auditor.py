"""Offline JavaScript Endpoint, Source-Map & Secret Leak Auditor for ReconTools.

Analyzes locally saved JavaScript bundles (zero network calls) to extract API
endpoints, detect exposed sourceMappingURL directives, and flag accidentally
embedded client-side secrets with automatic token redaction for safe reporting.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Pattern, Sequence, Tuple

ENDPOINT_RE: Pattern[str] = re.compile(
    r"""["'`](\/(?:api|v[0-9]+|graphql|auth|oauth|admin|internal|debug|swagger|openapi|actuator|metrics|health)[A-Za-z0-9_\-\/\.\{\}:]*)["'`]""",
    re.IGNORECASE,
)

WS_URL_RE: Pattern[str] = re.compile(r"""["'`](wss?:\/\/[A-Za-z0-9\.\-:]+(?:\/[A-Za-z0-9_\-\/\.]*)?)["'`]""")

SOURCEMAP_RE: Pattern[str] = re.compile(r"^[ \t]*\/\/[#@][ \t]*sourceMappingURL=(.+)$", re.MULTILINE)

SENSITIVE_PATH_TOKENS = ("admin", "internal", "debug", "swagger", "openapi", "actuator", "metrics")

SECRET_PATTERNS: Tuple[Tuple[str, str, Pattern[str]], ...] = (
    ("aws_access_key", "high", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("google_api_key", "medium", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("github_token", "high", re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("stripe_live_key", "high", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")),
    ("openai_key", "high", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b")),
    ("private_key_pem", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("jwt_token", "medium", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
)


def redact_secret(value: str) -> str:
    """Mask the middle of a secret so reports never leak full credentials."""
    clean = value.strip()
    if len(clean) <= 10:
        return "***"
    return f"{clean[:6]}...{clean[-4:]}"


@dataclass(frozen=True)
class SecretFinding:
    rule: str
    severity: str
    redacted_match: str
    line_number: int


def audit_js_content(content: str, source_name: str = "<memory>") -> Dict[str, Any]:
    """Audit a JavaScript string for endpoints, source maps, and embedded secrets."""
    endpoints = sorted({m.group(1) for m in ENDPOINT_RE.finditer(content)})
    websockets = sorted({m.group(1) for m in WS_URL_RE.finditer(content)})
    source_maps = [m.group(1).strip() for m in SOURCEMAP_RE.finditer(content)]

    sensitive_endpoints = [
        ep for ep in endpoints if any(tok in ep.lower() for tok in SENSITIVE_PATH_TOKENS)
    ]

    findings: List[SecretFinding] = []
    seen = set()
    for line_no, line in enumerate(content.splitlines(), start=1):
        for rule_name, severity, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                raw = match.group(1)
                redacted = redact_secret(raw)
                dedup_key = (rule_name, redacted, line_no)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                findings.append(
                    SecretFinding(
                        rule=rule_name,
                        severity=severity,
                        redacted_match=redacted,
                        line_number=line_no,
                    )
                )

    return {
        "source": source_name,
        "endpoint_count": len(endpoints),
        "endpoints": endpoints,
        "sensitive_endpoints": sensitive_endpoints,
        "websocket_urls": websockets,
        "source_maps": source_maps,
        "secret_count": len(findings),
        "secret_findings": [asdict(f) for f in findings],
    }


def format_markdown_report(result: Dict[str, Any]) -> str:
    lines = [
        f"# JS Recon Audit: `{result['source']}`",
        "",
        f"- **Endpoints discovered:** {result['endpoint_count']} ({len(result['sensitive_endpoints'])} sensitive)",
        f"- **WebSocket URLs:** {len(result['websocket_urls'])}",
        f"- **Source maps exposed:** {len(result['source_maps'])}",
        f"- **Potential secrets flagged:** {result['secret_count']}",
    ]
    if result["sensitive_endpoints"]:
        lines.extend(["", "## Sensitive Endpoints"])
        lines.extend(f"- `{ep}`" for ep in result["sensitive_endpoints"])
    if result["secret_findings"]:
        lines.extend(["", "## Redacted Secret Findings"])
        for f in result["secret_findings"]:
            lines.append(
                f"- **[{f['severity'].upper()}]** `{f['rule']}` (line {f['line_number']}): `{f['redacted_match']}`"
            )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline JS endpoint & secret leak auditor.")
    parser.add_argument("file", type=Path, help="Path to local JavaScript bundle")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    args = parser.parse_args(argv)

    text = args.file.read_text(encoding="utf-8", errors="replace")
    result = audit_js_content(text, source_name=args.file.name)
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(format_markdown_report(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
