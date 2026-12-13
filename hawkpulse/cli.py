"""
HawkPulse CLI entrypoint.

    hawkpulse recon --config config/settings.yaml
    hawkpulse audit --config config/settings.yaml
    hawkpulse report --config config/settings.yaml

Every subcommand loads settings + scope first and refuses to proceed if
scope.json is missing or empty — there is no "scan everything" fallback.
"""

from __future__ import annotations

import asyncio
import logging

import typer
from rich.console import Console
from rich.table import Table

from hawkpulse.core.loader import load_scope, load_settings
from hawkpulse.core.rate_limiter import RateLimiter
from hawkpulse.core.scope import ScopeEngine
from hawkpulse.modules.recon import ReconEngine
from hawkpulse.modules.soc_telemetry import TelemetryLogger
from hawkpulse.modules.triage_report import TriageEngine
from hawkpulse.modules.web_audit import WebAuditEngine

app = typer.Typer(help="HawkPulse: scope-aware recon and triage toolkit.")
console = Console()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")


def _load_everything(config_path: str):
    settings = load_settings(config_path)
    scope_config = load_scope(settings.engagement.scope_file)
    scope = ScopeEngine(scope_config)
    rate_limiter = RateLimiter(
        requests_per_second=settings.rate_limit.requests_per_second,
        burst=settings.rate_limit.burst,
        per_host=settings.rate_limit.per_host,
    )
    telemetry = TelemetryLogger(
        log_dir=settings.soc_telemetry.log_dir,
        log_level=settings.soc_telemetry.log_level,
    )

    if not scope_config.in_scope:
        console.print("[bold red]scope.json has no in_scope hosts. Refusing to run.[/bold red]")
        raise typer.Exit(code=1)

    return settings, scope, rate_limiter, telemetry


@app.command()
def recon(
    config: str = typer.Option("config/settings.yaml", help="Path to settings.yaml"),
    base_domain: list[str] = typer.Option(..., help="Base domain(s) to enumerate subdomains for"),
) -> None:
    """Run subdomain enumeration + fingerprinting against in-scope domains."""
    settings, scope, rate_limiter, telemetry = _load_everything(config)

    unauthorized = [d for d in base_domain if not scope.is_authorized(d)]
    if unauthorized:
        console.print(f"[bold red]Refusing: not in scope: {unauthorized}[/bold red]")
        raise typer.Exit(code=1)

    engine = ReconEngine(scope=scope, settings=settings.recon, rate_limiter=rate_limiter)
    hosts = asyncio.run(engine.run(base_domain))

    table = Table(title="Recon results")
    table.add_column("Host")
    table.add_column("In scope")
    table.add_column("IPs")
    table.add_column("Technologies")
    for h in hosts:
        table.add_row(h.hostname, str(h.in_scope), ", ".join(h.ip_addresses), ", ".join(h.technologies))
    console.print(table)
    telemetry.flush()


@app.command()
def audit(
    config: str = typer.Option("config/settings.yaml", help="Path to settings.yaml"),
    host: str = typer.Option(..., help="In-scope host to audit"),
    endpoint: list[str] = typer.Option([], help="Known endpoints to probe (repeatable)"),
) -> None:
    """Run directory bruteforce + injection probing against a single in-scope host."""
    settings, scope, rate_limiter, telemetry = _load_everything(config)

    if not scope.is_authorized(host):
        console.print(f"[bold red]Refusing: '{host}' is not in scope.[/bold red]")
        raise typer.Exit(code=1)

    from hawkpulse.core.models import Host as HostModel

    host_obj = HostModel(hostname=host, in_scope=True)
    engine = WebAuditEngine(scope=scope, settings=settings.web_audit, rate_limiter=rate_limiter)

    async def _run():
        findings = await engine.bruteforce_directories(host_obj)
        if endpoint:
            findings += await engine.probe_injection_points(host_obj, endpoint)
        return findings

    findings = asyncio.run(_run())

    console.print(f"[bold]{len(findings)} findings[/bold]")
    for f in findings:
        console.print(f"  [{f.severity.value.upper()}] {f.title} ({f.host}{f.endpoint or ''})")
    telemetry.flush()


@app.command()
def report(
    config: str = typer.Option("config/settings.yaml", help="Path to settings.yaml"),
) -> None:
    """Generate a triage report from previously collected findings (JSON-fed)."""
    settings, scope, rate_limiter, telemetry = _load_everything(config)
    triage = TriageEngine(
        output_dir=settings.reporting.output_dir,
        report_format=settings.reporting.format,
    )
    console.print(
        "[yellow]No findings source wired up yet — pipe recon/audit output into "
        "a findings file and extend this command to load it.[/yellow]"
    )


if __name__ == "__main__":
    app()
