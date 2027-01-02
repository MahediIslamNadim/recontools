"""Continuous Attack-Surface Baseline Diff Engine for ReconTools Ultimate."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Tuple


@dataclass(frozen=True)
class AttackSurfaceDiff:
    target: str
    baseline_score: int
    current_score: int
    score_delta: int  # >0 regression, <0 improvement
    baseline_grade: str
    current_grade: str
    new_findings: Tuple[Mapping[str, Any], ...]
    resolved_findings: Tuple[Mapping[str, Any], ...]
    new_ips: Tuple[str, ...]
    removed_ips: Tuple[str, ...]


def _finding_key(item: Mapping[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(item.get("pillar", "")),
        str(item.get("severity", "")),
        str(item.get("title", "")),
        str(item.get("evidence", "")),
    )


def diff_reports(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> AttackSurfaceDiff:
    """Compare two ReconTools Ultimate JSON report payloads for continuous ASM monitoring."""
    base_findings = list(baseline.get("findings") or ())
    curr_findings = list(current.get("findings") or ())

    base_map = {_finding_key(f): f for f in base_findings}
    curr_map = {_finding_key(f): f for f in curr_findings}

    new_f = tuple(curr_map[k] for k in curr_map if k not in base_map)
    resolved_f = tuple(base_map[k] for k in base_map if k not in curr_map)

    base_ips = set(str(ip) for ip in (baseline.get("resolved_ips") or ()))
    curr_ips = set(str(ip) for ip in (current.get("resolved_ips") or ()))

    b_score = int(baseline.get("risk_score", 0))
    c_score = int(current.get("risk_score", 0))

    return AttackSurfaceDiff(
        target=str(current.get("target", baseline.get("target", "unknown"))),
        baseline_score=b_score,
        current_score=c_score,
        score_delta=c_score - b_score,
        baseline_grade=str(baseline.get("grade", "N/A")),
        current_grade=str(current.get("grade", "N/A")),
        new_findings=new_f,
        resolved_findings=resolved_f,
        new_ips=tuple(sorted(curr_ips - base_ips)),
        removed_ips=tuple(sorted(base_ips - curr_ips)),
    )


def render_diff_markdown(diff: AttackSurfaceDiff) -> str:
    sign = "+" if diff.score_delta > 0 else ""
    trend = "Regression" if diff.score_delta > 0 else ("Improved" if diff.score_delta < 0 else "Unchanged")
    lines = [
        f"# Attack-Surface Diff Report — `{diff.target}`",
        "",
        f"- **Risk Score:** `{diff.baseline_score}` ({diff.baseline_grade}) → `{diff.current_score}` ({diff.current_grade}) | Delta: `{sign}{diff.score_delta}` ({trend})",
        f"- **New Findings:** {len(diff.new_findings)} | **Resolved Findings:** {len(diff.resolved_findings)}",
        f"- **New IPs:** {', '.join(diff.new_ips) if diff.new_ips else 'None'}",
        f"- **Removed IPs:** {', '.join(diff.removed_ips) if diff.removed_ips else 'None'}",
        "",
    ]
    if diff.new_findings:
        lines.append("## New Findings")
        for f in diff.new_findings:
            lines.append(f"- **[{f.get('severity')}]** `{f.get('pillar')}` — {f.get('title')} (`{f.get('evidence')}`)")
        lines.append("")
    if diff.resolved_findings:
        lines.append("## Resolved Findings")
        for f in diff.resolved_findings:
            lines.append(f"- ~~**[{f.get('severity')}]** `{f.get('pillar')}` — {f.get('title')}~~")
        lines.append("")
    return "\n".join(lines)
