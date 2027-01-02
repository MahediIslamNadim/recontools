"""Multi-format executive reporter (JSON, Markdown, and self-contained Dark HTML Dashboard)."""

from __future__ import annotations

from dataclasses import asdict
import html
import json
from pathlib import Path
from typing import Sequence

from recon_ultimate.pipeline import ReconReport


def render_json(report: ReconReport) -> str:
    payload = {
        "target": report.target,
        "generated_at_utc": report.generated_at_utc,
        "mode": report.mode,
        "resolved_ips": list(report.resolved_ips),
        "risk_score": report.risk_score,
        "grade": report.grade,
        "severity_counts": dict(report.severity_counts),
        "findings": [asdict(f) for f in report.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_markdown(report: ReconReport) -> str:
    lines = [
        f"# ReconTools Ultimate Report — `{report.target}`",
        "",
        f"- **Generated (UTC):** {report.generated_at_utc}",
        f"- **Mode:** `{report.mode}`",
        f"- **Security Grade:** **{report.grade}** (Risk Score: `{report.risk_score}/100`)",
        f"- **Resolved IPs:** {', '.join(report.resolved_ips) if report.resolved_ips else 'N/A'}",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| :---: | :---: | :---: | :---: | :---: |",
        (
            f"| {report.severity_counts.get('CRITICAL', 0)} "
            f"| {report.severity_counts.get('HIGH', 0)} "
            f"| {report.severity_counts.get('MEDIUM', 0)} "
            f"| {report.severity_counts.get('LOW', 0)} "
            f"| {report.severity_counts.get('INFO', 0)} |"
        ),
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("No security posture issues detected.")
    else:
        lines.extend([
            "| Severity | Pillar | Title | Evidence | Remediation |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in report.findings:
            esc = lambda s: s.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| **{esc(f.severity)}** | `{esc(f.pillar)}` | {esc(f.title)} | `{esc(f.evidence)}` | {esc(f.remediation)} |"
            )

    return "\n".join(lines) + "\n"


def render_html(report: ReconReport) -> str:
    """Render a self-contained, XSS-safe dark-mode executive HTML dashboard."""
    e = html.escape
    badge_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#38bdf8",
        "INFO": "#94a3b8",
    }

    rows = []
    for f in report.findings:
        color = badge_colors.get(f.severity, "#94a3b8")
        rows.append(
            "<tr>"
            f"<td><span class='badge' style='background:{color}'>{e(f.severity)}</span></td>"
            f"<td><code>{e(f.pillar)}</code></td>"
            f"<td><strong>{e(f.title)}</strong></td>"
            f"<td><code>{e(f.evidence)}</code></td>"
            f"<td>{e(f.remediation)}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No findings detected.</td></tr>"
    ips_text = ", ".join(report.resolved_ips) if report.resolved_ips else "N/A"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ReconTools Ultimate — {e(report.target)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    h1 {{ margin: 0 0 8px; font-size: 1.75rem; }}
    .meta {{ color: #94a3b8; font-size: 0.9rem; margin-bottom: 20px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
    .card .label {{ font-size: 0.78rem; color: #94a3b8; text-transform: uppercase; }}
    .card .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; font-size: 0.9rem; }}
    th {{ background: #0b1220; color: #94a3b8; font-size: 0.8rem; text-transform: uppercase; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; color: #0f172a; font-weight: 700; font-size: 0.75rem; }}
    code {{ background: #0b1220; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>ReconTools Ultimate Report: {e(report.target)}</h1>
    <div class="meta">Mode: {e(report.mode)} &bull; Generated: {e(report.generated_at_utc)} &bull; IPs: {e(ips_text)}</div>
    <div class="kpis">
      <div class="card"><div class="label">Security Grade</div><div class="val">{e(report.grade)}</div></div>
      <div class="card"><div class="label">Risk Score</div><div class="val">{report.risk_score}/100</div></div>
      <div class="card"><div class="label">Critical</div><div class="val" style="color:#ef4444">{report.severity_counts.get('CRITICAL', 0)}</div></div>
      <div class="card"><div class="label">High</div><div class="val" style="color:#f97316">{report.severity_counts.get('HIGH', 0)}</div></div>
      <div class="card"><div class="label">Medium</div><div class="val" style="color:#eab308">{report.severity_counts.get('MEDIUM', 0)}</div></div>
      <div class="card"><div class="label">Low / Info</div><div class="val" style="color:#38bdf8">{report.severity_counts.get('LOW', 0) + report.severity_counts.get('INFO', 0)}</div></div>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Pillar</th><th>Title</th><th>Evidence</th><th>Remediation</th></tr></thead>
      <tbody>{table_body}</tbody>
    </table>
  </div>
</body>
</html>
"""


def write_reports(report: ReconReport, out_dir: str | Path, formats: Sequence[str] = ("json", "md", "html")) -> list[Path]:
    """Write selected report formats safely to out_dir and return created paths."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in report.target)
    written: list[Path] = []

    req = set(f.lower() for f in formats)
    if "all" in req:
        req = {"json", "md", "html"}

    if "json" in req:
        p = dest / f"{safe_name}_report.json"
        p.write_text(render_json(report), encoding="utf-8")
        written.append(p)
    if "md" in req:
        p = dest / f"{safe_name}_report.md"
        p.write_text(render_markdown(report), encoding="utf-8")
        written.append(p)
    if "html" in req:
        p = dest / f"{safe_name}_report.html"
        p.write_text(render_html(report), encoding="utf-8")
        written.append(p)

    return written
