"""Multi-format executive reporter: JSON, Markdown, SARIF 2.1.0, Safe CSV & Interactive HTML Dashboard."""

from __future__ import annotations

import csv
from dataclasses import asdict
import html
import io
import json
from pathlib import Path
from typing import Sequence

from recon_ultimate import __version__
from recon_ultimate.pipeline import ReconReport


def _safe_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)."""
    text = str(value).replace("\r", " ").replace("\n", " ")
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return "'" + text
    return text


def render_json(report: ReconReport) -> str:
    payload = {
        "target": report.target,
        "generated_at_utc": report.generated_at_utc,
        "mode": report.mode,
        "resolved_ips": list(report.resolved_ips),
        "technologies": list(report.technologies),
        "prioritized_subdomains": list(report.prioritized_subdomains),
        "risk_score": report.risk_score,
        "grade": report.grade,
        "severity_counts": dict(report.severity_counts),
        "findings": [asdict(f) for f in report.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_csv(report: ReconReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["target", "severity", "pillar", "title", "evidence", "remediation"])
    for f in report.findings:
        writer.writerow([
            _safe_csv_cell(report.target),
            _safe_csv_cell(f.severity),
            _safe_csv_cell(f.pillar),
            _safe_csv_cell(f.title),
            _safe_csv_cell(f.evidence),
            _safe_csv_cell(f.remediation),
        ])
    return buf.getvalue()


def render_sarif(report: ReconReport) -> str:
    """Export findings in SARIF 2.1.0 format for GitHub Code Scanning & CI/CD."""
    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }
    results = []
    for idx, f in enumerate(report.findings, start=1):
        rule_id = f"RECON-{f.pillar}-{idx:03d}"
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(f.severity, "note"),
            "message": {"text": f"{f.title} | Evidence: {f.evidence} | Remediation: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": report.target},
                }
            }],
            "properties": {
                "pillar": f.pillar,
                "severity": f.severity,
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ReconTools Ultimate",
                    "version": __version__,
                    "informationUri": "https://github.com/MahediIslamNadim/recontools",
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render_markdown(report: ReconReport) -> str:
    lines = [
        f"# ReconTools Ultimate Report — `{report.target}`",
        "",
        f"- **Generated (UTC):** {report.generated_at_utc}",
        f"- **Mode:** `{report.mode}`",
        f"- **Security Grade:** **{report.grade}** (Risk Score: `{report.risk_score}/100`)",
        f"- **Resolved IPs:** {', '.join(report.resolved_ips) if report.resolved_ips else 'N/A'}",
    ]
    if report.technologies:
        lines.append(f"- **Detected Stack:** {', '.join(report.technologies)}")
    lines.extend([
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
    ])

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

    if report.prioritized_subdomains:
        lines.extend(["", "## Prioritized Subdomains", ""])
        for sub in report.prioritized_subdomains[:25]:
            lines.append(f"- `{sub}`")

    return "\n".join(lines) + "\n"


def render_html(report: ReconReport) -> str:
    """Render a self-contained, XSS-safe interactive dark-mode executive HTML dashboard."""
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
            f"<tr data-sev='{e(f.severity)}'>"
            f"<td><span class='badge' style='background:{color}'>{e(f.severity)}</span></td>"
            f"<td><code>{e(f.pillar)}</code></td>"
            f"<td><strong>{e(f.title)}</strong></td>"
            f"<td><code>{e(f.evidence)}</code></td>"
            f"<td>{e(f.remediation)}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No findings detected.</td></tr>"
    ips_text = ", ".join(report.resolved_ips) if report.resolved_ips else "N/A"
    tech_chips = "".join(f"<span class='chip'>{e(t)}</span>" for t in report.technologies)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ReconTools Ultimate — {e(report.target)}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    h1 {{ margin: 0 0 8px; font-size: 1.75rem; color: #f8fafc; }}
    .meta {{ color: #94a3b8; font-size: 0.9rem; margin-bottom: 14px; }}
    .chips {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 18px; }}
    .chip {{ background: #1e293b; border: 1px solid #334155; padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; color: #7dd3fc; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
    .card .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; }}
    .card .val {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }}
    .controls input {{ flex: 1; min-width: 220px; background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 8px; padding: 8px 12px; }}
    .pill {{ background: #1e293b; color: #cbd5e1; border: 1px solid #334155; border-radius: 999px; padding: 6px 12px; cursor: pointer; font-size: 0.8rem; font-weight: 600; }}
    .pill.active {{ background: #0284c7; border-color: #0284c7; color: #fff; }}
    table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #334155; vertical-align: top; font-size: 0.9rem; }}
    th {{ background: #0f172a; color: #94a3b8; font-size: 0.78rem; text-transform: uppercase; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; color: #0f172a; font-weight: 700; font-size: 0.75rem; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>ReconTools Ultimate v{e(__version__)}: {e(report.target)}</h1>
    <div class="meta">Mode: {e(report.mode)} &bull; Generated: {e(report.generated_at_utc)} &bull; IPs: {e(ips_text)}</div>
    <div class="chips">{tech_chips}</div>
    <div class="kpis">
      <div class="card"><div class="label">Security Grade</div><div class="val">{e(report.grade)}</div></div>
      <div class="card"><div class="label">Risk Score</div><div class="val">{report.risk_score}/100</div></div>
      <div class="card"><div class="label">Critical</div><div class="val" style="color:#ef4444">{report.severity_counts.get('CRITICAL', 0)}</div></div>
      <div class="card"><div class="label">High</div><div class="val" style="color:#f97316">{report.severity_counts.get('HIGH', 0)}</div></div>
      <div class="card"><div class="label">Medium</div><div class="val" style="color:#eab308">{report.severity_counts.get('MEDIUM', 0)}</div></div>
      <div class="card"><div class="label">Low / Info</div><div class="val" style="color:#38bdf8">{report.severity_counts.get('LOW', 0) + report.severity_counts.get('INFO', 0)}</div></div>
    </div>
    <div class="controls">
      <input id="q" type="search" placeholder="Search findings, pillars, or evidence..." oninput="applyFilter()" />
      <button class="pill active" onclick="setSev('ALL', this)">ALL</button>
      <button class="pill" onclick="setSev('CRITICAL', this)">CRITICAL</button>
      <button class="pill" onclick="setSev('HIGH', this)">HIGH</button>
      <button class="pill" onclick="setSev('MEDIUM', this)">MEDIUM</button>
      <button class="pill" onclick="setSev('LOW', this)">LOW</button>
      <button class="pill" onclick="setSev('INFO', this)">INFO</button>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Pillar</th><th>Title</th><th>Evidence</th><th>Remediation</th></tr></thead>
      <tbody id="rows">{table_body}</tbody>
    </table>
  </div>
  <script>
    let activeSev = 'ALL';
    function setSev(sev, btn) {{
      activeSev = sev;
      document.querySelectorAll('.pill').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilter();
    }}
    function applyFilter() {{
      const q = document.getElementById('q').value.toLowerCase();
      document.querySelectorAll('#rows tr[data-sev]').forEach(tr => {{
        const okSev = activeSev === 'ALL' || tr.dataset.sev === activeSev;
        const okText = !q || tr.textContent.toLowerCase().includes(q);
        tr.style.display = (okSev && okText) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""


def write_reports(
    report: ReconReport,
    out_dir: str | Path,
    formats: Sequence[str] = ("json", "md", "html", "sarif", "csv"),
) -> list[Path]:
    """Write selected report formats safely to out_dir and return created paths."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in report.target)
    written: list[Path] = []

    req = set(f.lower() for f in formats)
    if "all" in req:
        req = {"json", "md", "html", "sarif", "csv"}

    writers = (
        ("json", f"{safe_name}_report.json", render_json),
        ("md", f"{safe_name}_report.md", render_markdown),
        ("html", f"{safe_name}_report.html", render_html),
        ("sarif", f"{safe_name}_report.sarif", render_sarif),
        ("csv", f"{safe_name}_report.csv", render_csv),
    )
    for key, fname, fn in writers:
        if key in req:
            p = dest / fname
            p.write_text(fn(report), encoding="utf-8")
            written.append(p)

    return written
