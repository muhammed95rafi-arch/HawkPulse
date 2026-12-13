"""
Alternate triage/report generator (v2), kept separate from
modules/triage_report.py. Auto-assigns a P1-P5 tier from each finding's
CVSS score, sorts findings by severity then score, and renders both a
markdown and an HTML report (HTML version wraps the markdown in a
<pre> block with basic styling).

Imports point to the _v2 core file (models_v2.Finding/SeverityTier/
TelemetryAlert) since that is the version that defines these class names.
"""

from __future__ import annotations

import html
from pathlib import Path

from hawkpulse.core.models_v2 import Finding, SeverityTier, TelemetryAlert


class TriageReportGenerator:
    @staticmethod
    def score_to_tier(cvss_score: float) -> SeverityTier:
        if cvss_score >= 9.0:
            return SeverityTier.P1
        if cvss_score >= 7.0:
            return SeverityTier.P2
        if cvss_score >= 4.0:
            return SeverityTier.P3
        if cvss_score > 0.0:
            return SeverityTier.P4
        return SeverityTier.P5

    def triage_findings(self, findings: list[Finding]) -> list[Finding]:
        tier_rank = {
            SeverityTier.P1: 1,
            SeverityTier.P2: 2,
            SeverityTier.P3: 3,
            SeverityTier.P4: 4,
            SeverityTier.P5: 5,
        }
        for f in findings:
            f.severity = self.score_to_tier(f.cvss_score)
        return sorted(findings, key=lambda x: (tier_rank[x.severity], -x.cvss_score))

    def build_markdown(
        self,
        title: str,
        findings: list[Finding],
        alerts: list[TelemetryAlert] | None = None,
        ai_summary: str | None = None,
    ) -> str:
        ordered = self.triage_findings(findings)
        lines: list[str] = [
            f"# {title}",
            "",
            "## Executive Summary",
            f"- **Total Findings:** {len(ordered)}",
            f"- **P1 Critical:** {sum(1 for f in ordered if f.severity == SeverityTier.P1)}",
            f"- **P2 High:** {sum(1 for f in ordered if f.severity == SeverityTier.P2)}",
            f"- **P3 Medium:** {sum(1 for f in ordered if f.severity == SeverityTier.P3)}",
            f"- **P4 Low:** {sum(1 for f in ordered if f.severity == SeverityTier.P4)}",
            f"- **P5 Informational:** {sum(1 for f in ordered if f.severity == SeverityTier.P5)}",
            "",
        ]

        if ai_summary:
            lines.extend(["## AI-Assisted Triage Synthesis", ai_summary, ""])

        lines.append("## Vulnerability Findings")
        if not ordered:
            lines.append("_No confirmed findings in this run._")
        for idx, f in enumerate(ordered, start=1):
            lines.extend(
                [
                    f"### {idx}. [{f.severity.value}] {f.title} (CVSS {f.cvss_score:.1f})",
                    f"- **Target:** `{f.target}`",
                    f"- **Category:** {f.category} | **Confidence:** {f.confidence}",
                    f"- **CVSS Vector:** `{f.cvss_vector}`",
                    f"- **Evidence:** {f.evidence}",
                    f"- **Remediation:** {f.remediation}",
                    "",
                ]
            )

        if alerts:
            lines.append("## SOC Telemetry & Threat Alerts")
            for a in alerts:
                lines.append(
                    f"- **[{a.severity.value}] {a.alert_type}** (`{a.source_ip or 'N/A'}`): {a.summary}"
                )
            lines.append("")

        return "\n".join(lines)

    def write_reports(
        self,
        output_dir: str | Path,
        base_name: str,
        title: str,
        findings: list[Finding],
        alerts: list[TelemetryAlert] | None = None,
        ai_summary: str | None = None,
    ) -> tuple[Path, Path]:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        md_content = self.build_markdown(title, findings, alerts=alerts, ai_summary=ai_summary)
        md_file = out_path / f"{base_name}.md"
        md_file.write_text(md_content, encoding="utf-8")

        html_file = out_path / f"{base_name}.html"
        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; line-height: 1.5; color: #1f2937; }}
    pre {{ background: #111827; color: #f9fafb; padding: 1rem; border-radius: 6px; overflow-x: auto; }}
    h1, h2, h3 {{ color: #0f172a; }}
  </style>
</head>
<body>
  <pre>{html.escape(md_content)}</pre>
</body>
</html>"""
        html_file.write_text(html_doc, encoding="utf-8")
        return md_file, html_file
