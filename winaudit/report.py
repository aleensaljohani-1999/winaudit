from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import TextIO

from winaudit.models import AssessmentReport, Severity


class ReportGenerator:
    """Generates assessment reports in text, JSON, and HTML formats."""

    SEVERITY_COLORS = {
        Severity.CRITICAL: "#dc2626",
        Severity.HIGH: "#ea580c",
        Severity.MEDIUM: "#d97706",
        Severity.LOW: "#16a34a",
        Severity.INFO: "#2563eb",
    }

    def text(self, report: AssessmentReport, out: TextIO | None = None) -> str:
        lines = [
            "=" * 70,
            "  WINDOWS SECURITY ASSESSMENT REPORT",
            "=" * 70,
            f"  Target   : {report.target}",
            f"  Assessor : {report.assessor}",
            f"  Date     : {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"  Findings : {len(report.findings)}  |  Risk Score: {report.risk_score}",
            "=" * 70,
            "",
        ]

        severity_order = [
            Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
            Severity.LOW, Severity.INFO,
        ]

        for sev in severity_order:
            findings = report.findings_by_severity(sev)
            if not findings:
                continue
            lines.append(f"[{sev.value}]")
            lines.append("-" * 70)
            for f in findings:
                lines += [
                    f"  ID          : {f.id}",
                    f"  Title       : {f.title}",
                    f"  Description : {f.description}",
                    f"  Evidence    : {f.evidence}",
                    f"  Fix         : {f.recommendation}",
                ]
                if f.cve:
                    lines.append(f"  CVE         : {f.cve}")
                lines.append("")

        lines += [
            "=" * 70,
            "  SUMMARY",
            "-" * 70,
            f"  Critical : {report.critical_count}",
            f"  High     : {report.high_count}",
            f"  Medium   : {len(report.findings_by_severity(Severity.MEDIUM))}",
            f"  Low      : {len(report.findings_by_severity(Severity.LOW))}",
            f"  Info     : {len(report.findings_by_severity(Severity.INFO))}",
            "=" * 70,
        ]

        output = "\n".join(lines)
        if out:
            out.write(output)
        return output

    def json(self, report: AssessmentReport, indent: int = 2) -> str:
        data = {
            "target": report.target,
            "assessor": report.assessor,
            "generated": datetime.now(timezone.utc).isoformat(),
            "risk_score": report.risk_score,
            "summary": {
                "critical": report.critical_count,
                "high": report.high_count,
                "medium": len(report.findings_by_severity(Severity.MEDIUM)),
                "low": len(report.findings_by_severity(Severity.LOW)),
                "info": len(report.findings_by_severity(Severity.INFO)),
            },
            "findings": [f.to_dict() for f in report.findings],
            "metadata": report.metadata,
        }
        return json.dumps(data, indent=indent)

    def html(self, report: AssessmentReport) -> str:
        finding_rows = ""
        for f in sorted(report.findings, key=lambda x: x.severity, reverse=True):
            color = self.SEVERITY_COLORS.get(f.severity, "#666")
            badge = (
                f'<span style="background:{color};color:#fff;padding:2px 8px;'
                f'border-radius:4px;font-size:0.8em;font-weight:bold">'
                f'{f.severity.value}</span>'
            )
            finding_rows += f"""
            <tr>
              <td>{f.id}</td>
              <td>{badge}</td>
              <td><strong>{f.title}</strong><br><small>{f.description[:120]}...</small></td>
              <td><code style="font-size:0.8em">{f.evidence[:80]}</code></td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Security Assessment — {report.target}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 40px; color: #1a1a1a; }}
    h1 {{ border-bottom: 2px solid #dc2626; padding-bottom: 8px; }}
    .meta {{ color: #666; margin-bottom: 24px; }}
    .score {{ font-size: 2em; font-weight: bold; color: #dc2626; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 24px; }}
    th {{ background: #1e293b; color: #fff; padding: 10px; text-align: left; }}
    td {{ padding: 10px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }}
    tr:hover {{ background: #f8fafc; }}
    .summary {{ display: flex; gap: 16px; margin: 24px 0; }}
    .card {{ padding: 16px 24px; border-radius: 8px; color: #fff; text-align: center; }}
    .card .num {{ font-size: 2em; font-weight: bold; }}
  </style>
</head>
<body>
  <h1>Windows Security Assessment Report</h1>
  <div class="meta">
    <strong>Target:</strong> {report.target} &nbsp;|&nbsp;
    <strong>Assessor:</strong> {report.assessor} &nbsp;|&nbsp;
    <strong>Date:</strong> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}
  </div>
  <div>Risk Score: <span class="score">{report.risk_score}</span></div>
  <div class="summary">
    <div class="card" style="background:#dc2626"><div class="num">{report.critical_count}</div>Critical</div>
    <div class="card" style="background:#ea580c"><div class="num">{report.high_count}</div>High</div>
    <div class="card" style="background:#d97706"><div class="num">{len(report.findings_by_severity(Severity.MEDIUM))}</div>Medium</div>
    <div class="card" style="background:#16a34a"><div class="num">{len(report.findings_by_severity(Severity.LOW))}</div>Low</div>
  </div>
  <table>
    <thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Evidence</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</body>
</html>"""
