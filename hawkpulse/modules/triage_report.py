"""
Triage/report module: deduplicates findings, optionally sends them through
an LLM for a first-pass false-positive review (see integrations/llm_client.py),
and renders a final report in markdown/json/html for submission.
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from pathlib import Path

from hawkpulse.core.models import Finding, Severity

logger = logging.getLogger("hawkpulse.triage_report")

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class TriageEngine:
    def __init__(self, output_dir: str, report_format: str = "markdown") -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.report_format = report_format

    @staticmethod
    def deduplicate(findings: list[Finding]) -> list[Finding]:
        """Collapse findings that share (host, endpoint, title) into one."""
        seen: dict[tuple[str, str | None, str], Finding] = {}
        for f in findings:
            key = (f.host, f.endpoint, f.title)
            if key not in seen:
                seen[key] = f
        return list(seen.values())

    @staticmethod
    def sort_by_severity(findings: list[Finding]) -> list[Finding]:
        return sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 99))

    def group_by_host(self, findings: list[Finding]) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            grouped[f.host].append(f)
        return dict(grouped)

    def render_markdown(self, findings: list[Finding], engagement_name: str) -> str:
        findings = self.sort_by_severity(self.deduplicate(findings))
        lines = [f"# HawkPulse Triage Report — {engagement_name}", ""]
        lines.append(f"Total findings: {len(findings)}")
        lines.append("")

        severity_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            severity_counts[f.severity.value] += 1
        lines.append("## Summary")
        for sev in ("critical", "high", "medium", "low", "info"):
            lines.append(f"- {sev.upper()}: {severity_counts.get(sev, 0)}")
        lines.append("")

        lines.append("## Findings")
        for f in findings:
            lines.append(f"### [{f.severity.value.upper()}] {f.title}")
            lines.append(f"- **Host:** {f.host}")
            if f.endpoint:
                lines.append(f"- **Endpoint:** {f.endpoint}")
            lines.append(f"- **Module:** {f.module}")
            lines.append(f"- **ID:** {f.id}")
            if f.cwe:
                lines.append(f"- **CWE:** {f.cwe}")
            lines.append(f"- **Reviewed for false positives:** {'yes' if f.false_positive_reviewed else 'NO — manual review required'}")
            lines.append("")
            lines.append(f.description)
            if f.evidence:
                lines.append("")
                lines.append("**Evidence:**")
                lines.append(f"```\n{f.evidence}\n```")
            if f.remediation:
                lines.append("")
                lines.append(f"**Suggested remediation:** {f.remediation}")
            lines.append("")
            lines.append("---")
            lines.append("")

        return "\n".join(lines)

    def render_json(self, findings: list[Finding], engagement_name: str) -> str:
        findings = self.sort_by_severity(self.deduplicate(findings))
        payload = {
            "engagement_name": engagement_name,
            "total_findings": len(findings),
            "findings": [json.loads(f.model_dump_json()) for f in findings],
        }
        return json.dumps(payload, indent=2)

    def write_report(self, findings: list[Finding], engagement_name: str) -> Path:
        if self.report_format == "json":
            content = self.render_json(findings, engagement_name)
            ext = "json"
        else:
            content = self.render_markdown(findings, engagement_name)
            ext = "md"

        safe_name = engagement_name.replace(" ", "_").lower()
        out_path = self.output_dir / f"{safe_name}_report.{ext}"
        out_path.write_text(content)
        logger.info("Report written to %s", out_path)
        return out_path
