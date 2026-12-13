"""
Alternate CLI entrypoint (v2), kept separate from cli.py. Ties together
the entire _v2 module set: recon_v2, web_audit_v2, llm_audit_v2,
soc_telemetry_v2, triage_report_v2, and integrations/llm_client_v2.

Usage:
    python -m hawkpulse.cli_v2 recon --domain staging.example.com
    python -m hawkpulse.cli_v2 web --urls https://staging.example.com/search?q=test
    python -m hawkpulse.cli_v2 llm --endpoint https://staging.example.com/api/chat
    python -m hawkpulse.cli_v2 soc --log-file /path/to/access.log

Imports point to the _v2 files since those are the versions that define
PayloadLoader, Finding, TelemetryAlert, ScopeConfig, LLMReportSynthesizer,
LLMAuditor, ReconOrchestrator, SOCTelemetryAnalyzer, TriageReportGenerator,
and WebAuditEngine with matching signatures.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from rich.console import Console
from rich.table import Table

from hawkpulse.core.loader_v2 import PayloadLoader
from hawkpulse.core.models_v2 import Finding, TelemetryAlert
from hawkpulse.core.scope_v2 import ScopeConfig
from hawkpulse.integrations.llm_client_v2 import LLMReportSynthesizer
from hawkpulse.modules.llm_audit_v2 import LLMAuditor
from hawkpulse.modules.recon_v2 import ReconOrchestrator
from hawkpulse.modules.soc_telemetry_v2 import SOCTelemetryAnalyzer
from hawkpulse.modules.triage_report_v2 import TriageReportGenerator
from hawkpulse.modules.web_audit_v2 import WebAuditEngine

console = Console()


def print_findings_table(findings: list[Finding]) -> None:
    table = Table(title="Triaged Security Findings")
    table.add_column("Tier", style="bold")
    table.add_column("CVSS")
    table.add_column("Module")
    table.add_column("Title")
    table.add_column("Target")
    for f in findings:
        table.add_row(f.severity.value, f"{f.cvss_score:.1f}", f.module, f.title, f.target)
    console.print(table)


async def run_pipeline(args: argparse.Namespace) -> None:
    scope = ScopeConfig.from_file(args.scope)
    loader = PayloadLoader(args.data_dir)
    reporter = TriageReportGenerator()
    findings: list[Finding] = []
    alerts: list[TelemetryAlert] = []

    if args.command == "recon":
        recon = ReconOrchestrator(scope=scope)
        wordlist = loader.load_lines("wordlists/common_subdomains.txt")
        subs = await recon.enumerate_subdomains(args.domain, fallback_wordlist=wordlist)
        hosts = await recon.probe_hosts(subs)
        for h in hosts:
            if h.alive:
                h.open_ports = await recon.scan_ports_nmap(h.host)
        console.print(f"[green]Discovered {len(hosts)} hosts; {sum(1 for x in hosts if x.alive)} alive.[/green]")

    elif args.command == "web":
        engine = WebAuditEngine(scope=scope)
        paths = loader.load_lines("payloads/sensitive_paths.txt")
        findings = await engine.run_audit(args.urls, sensitive_paths=paths, jwt_token=args.jwt)

    elif args.command == "llm":
        probes = loader.load_json("payloads/llm_injection_probes.json")
        auditor = LLMAuditor(scope=scope, probes=probes or None)
        findings = await auditor.audit_endpoint(
            args.endpoint,
            prompt_field=args.prompt_field,
            response_field=args.response_field,
        )

    elif args.command == "soc":
        soc = SOCTelemetryAnalyzer()
        if args.ip:
            rep = await soc.check_ip_reputation(args.ip)
            console.print_json(data=rep)
        if args.log_file:
            alerts = soc.analyze_log_file(args.log_file)
            console.print(f"[yellow]Generated {len(alerts)} SOC alerts.[/yellow]")

    ordered = reporter.triage_findings(findings)
    print_findings_table(ordered)

    llm_synth = LLMReportSynthesizer(provider=args.llm_provider, model=args.llm_model)
    summary = await llm_synth.summarize(
        reporter.build_markdown("Draft Findings", ordered, alerts=alerts)
    )
    md_path, html_path = reporter.write_reports(
        args.output_dir,
        base_name=args.report_name,
        title=f"HawkPulse Audit Report — {args.command.upper()}",
        findings=ordered,
        alerts=alerts,
        ai_summary=summary,
    )
    console.print(f"[cyan]Reports saved:[/cyan] {md_path} | {html_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="HawkPulse Security & SOC Framework")
    parser.add_argument("--scope", default="config/scope.example.json")
    parser.add_argument("--data-dir", default="data")
    parser.add_argument("--output-dir", default="outputs/reports")
    parser.add_argument("--report-name", default="audit_report")
    parser.add_argument("--llm-provider", choices=["none", "ollama", "gemini", "claude"], default="none")
    parser.add_argument("--llm-model", default=None)

    sub = parser.add_subparsers(dest="command", required=True)

    p_recon = sub.add_parser("recon")
    p_recon.add_argument("--domain", required=True)

    p_web = sub.add_parser("web")
    p_web.add_argument("--urls", nargs="+", required=True)
    p_web.add_argument("--jwt", default=None)

    p_llm = sub.add_parser("llm")
    p_llm.add_argument("--endpoint", required=True)
    p_llm.add_argument("--prompt-field", default="prompt")
    p_llm.add_argument("--response-field", default="response")

    p_soc = sub.add_parser("soc")
    p_soc.add_argument("--ip", default=None)
    p_soc.add_argument("--log-file", default=None)

    args = parser.parse_args()
    asyncio.run(run_pipeline(args))


if __name__ == "__main__":
    main()
