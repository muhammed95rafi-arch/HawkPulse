"""
Interactive console entrypoint, kept separate from cli.py / cli_v2.py.
Presents a numbered menu (recon / web / llm / soc / browser UI) and uses
load_module_flexible() to pick up either the base module or its _v2
counterpart, whichever is importable, instead of hardcoding one path.

Also starts a small localhost browser UI (background thread) to view
generated reports, with a /view?file= route that actually serves both
.html and .md files (unlike web_ui_v2.py's stubbed-out /file route).

Usage:
    python -m hawkpulse.console
"""

from __future__ import annotations

import asyncio
import html
import importlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from typing import Any

from hawkpulse.banner import print_banner


def load_module_flexible(module_names: list[str]) -> Any:
    """Loads a module even if saved with _v2 suffix or in a subfolder."""
    for name in module_names:
        try:
            return importlib.import_module(name)
        except ModuleNotFoundError:
            continue
    raise ModuleNotFoundError(f"Could not find any of: {module_names}")


def start_browser_ui(report_dir: Path, port: int = 8765) -> str:
    """Starts a lightweight localhost browser UI in a background thread."""
    report_dir.mkdir(parents=True, exist_ok=True)
    url = f"http://127.0.0.1:{port}"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            html_files = sorted(report_dir.glob("*.html"), reverse=True)
            md_files = sorted(report_dir.glob("*.md"), reverse=True)
            all_files = sorted(report_dir.glob("*"), reverse=True)

            if self.path == "/latest" and html_files:
                data = html_files[0].read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(data)
                return

            if self.path.startswith("/view?file="):
                fname = Path(self.path.split("=", 1)[1]).name
                target = report_dir / fname
                if target.exists() and target.is_file():
                    raw = target.read_text(encoding="utf-8", errors="ignore")
                    body = (
                        raw
                        if fname.endswith(".html")
                        else f"<pre style='background:#111827;color:#f9fafb;padding:16px;border-radius:8px;'>{html.escape(raw)}</pre>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(body.encode("utf-8"))
                    return

            items = "".join(
                f"<li><a href='/view?file={html.escape(f.name)}'>{html.escape(f.name)}</a></li>"
                for f in all_files
            )
            latest_link = "<a href='/latest'>Open Latest HTML Report</a>" if html_files else "No HTML report yet"
            page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>HawkPulse Control & Report UI</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
    a {{ color: #38bdf8; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .card {{ background: #1e293b; padding: 1.5rem; border-radius: 10px; max-width: 760px; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>HawkPulse Browser Interface</h1>
    <p><strong>Latest Report:</strong> {latest_link}</p>
    <p><strong>Markdown Reports:</strong> {len(md_files)} | <strong>HTML Reports:</strong> {len(html_files)}</p>
    <h2>Generated Reports</h2>
    <ul>{items or "<li>No reports generated yet.</li>"}</ul>
  </div>
</body>
</html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(page.encode("utf-8"))

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return url


def ensure_scope_file(base_dir: Path) -> Path:
    scope_path = base_dir / "scope_runtime.json"
    if not scope_path.exists():
        default_scope = {
            "authorized_engagement": True,
            "allowed_domains": ["example.com", "*.example.com"],
            "excluded_domains": [],
            "allowed_cidrs": ["127.0.0.1/32"],
            "excluded_ips": [],
        }
        scope_path.write_text(json.dumps(default_scope, indent=2), encoding="utf-8")
    return scope_path


async def run_choice() -> None:
    print_banner()
    base_dir = Path(__file__).resolve().parent
    report_dir = base_dir / "outputs" / "reports"
    scope_file = ensure_scope_file(base_dir)

    # console.py calls these modules using the _v2 class signatures
    # (ScopeConfig.from_file, ReconOrchestrator, WebAuditEngine(scope=...), etc.),
    # so the _v2 module must be tried first. Falling through to the v1 module
    # names is kept only so this still imports something if _v2 files are
    # ever removed from the project — it will not behave correctly against v1.
    scope_mod = load_module_flexible(["hawkpulse.core.scope_v2", "scope_v2", "hawkpulse.core.scope", "scope"])
    recon_mod = load_module_flexible(["hawkpulse.modules.recon_v2", "recon_v2", "hawkpulse.modules.recon", "recon"])
    web_mod = load_module_flexible(["hawkpulse.modules.web_audit_v2", "web_audit_v2", "hawkpulse.modules.web_audit", "web_audit"])
    llm_mod = load_module_flexible(["hawkpulse.modules.llm_audit_v2", "llm_audit_v2", "hawkpulse.modules.llm_audit", "llm_audit"])
    soc_mod = load_module_flexible(["hawkpulse.modules.soc_telemetry_v2", "soc_telemetry_v2", "hawkpulse.modules.soc_telemetry", "soc_telemetry"])
    triage_mod = load_module_flexible(["hawkpulse.modules.triage_report_v2", "triage_report_v2", "hawkpulse.modules.triage_report", "triage_report"])

    scope = scope_mod.ScopeConfig.from_file(scope_file)
    reporter = triage_mod.TriageReportGenerator()
    findings: list[Any] = []
    alerts: list[Any] = []
    label = "scan"

    while True:
        print("\n==========================================")
        print("       HAWKPULSE MODULE & UI CONSOLE      ")
        print("==========================================")
        print("[1] Recon & Asset Discovery")
        print("[2] Web & API Vulnerability Audit")
        print("[3] AI / LLM Security Auditor")
        print("[4] SOC Threat Intelligence & Log Analyzer")
        print("[5] Start / Show Browser UI (127.0.0.1)")
        print("[0] Exit")
        choice = input("\nChoose an option [0-5]: ").strip()

        if choice == "0":
            print("Exiting...")
            return

        if choice == "5":
            ui_url = start_browser_ui(report_dir, port=8765)
            print(f"[+] Browser UI running at: {ui_url}")
            input("Press Enter to return to menu...")
            continue

        if choice == "1":
            label = "recon"
            domain = input("Target domain (e.g. example.com): ").strip()
            recon = recon_mod.ReconOrchestrator(scope=scope)
            subs = await recon.enumerate_subdomains(domain)
            hosts = await recon.probe_hosts(subs)
            print(f"[+] Discovered {len(subs)} subdomains; alive hosts: {sum(1 for h in hosts if h.alive)}")
            break

        if choice == "2":
            label = "web_audit"
            print("\nSelect Web Check Type:")
            print("  [1] SQLi (Behavioral / URL & Double-Encoded)")
            print("  [2] XSS Context Analysis")
            print("  [3] Misconfigurations (CORS / Sensitive Paths / JWT)")
            print("  [4] Full Web Audit")
            sub = input("Choose [1-4]: ").strip()
            urls = [u.strip() for u in input("Target URL(s) (comma-separated): ").split(",") if u.strip()]
            jwt_tok = input("Optional JWT token (or Enter): ").strip() or None
            engine = web_mod.WebAuditEngine(scope=scope)

            import httpx
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                for u in urls:
                    if not scope.is_in_scope(u):
                        print(f"[!] Out of scope skipped: {u}")
                        continue
                    if sub == "1":
                        findings.extend(await engine.audit_sql_behavioral(client, u))
                    elif sub == "2":
                        findings.extend(await engine.audit_xss_context(client, u))
                    elif sub == "3":
                        findings.extend(
                            await engine.audit_misconfigurations(
                                client, u, ["/.env", "/.git/HEAD", "/openapi.json"], jwt_token=jwt_tok
                            )
                        )
                    else:
                        findings.extend(
                            await engine.run_audit(
                                [u], sensitive_paths=["/.env", "/.git/HEAD", "/openapi.json"], jwt_token=jwt_tok
                            )
                        )
            break

        if choice == "3":
            label = "llm_audit"
            endpoint = input("LLM endpoint URL: ").strip()
            p_field = input("Prompt JSON field [default: prompt]: ").strip() or "prompt"
            r_field = input("Response JSON field [default: response]: ").strip() or "response"
            auditor = llm_mod.LLMAuditor(scope=scope)
            findings = await auditor.audit_endpoint(endpoint, prompt_field=p_field, response_field=r_field)
            break

        if choice == "4":
            label = "soc_telemetry"
            print("\nSelect SOC Check:")
            print("  [1] IP Reputation")
            print("  [2] Log File Analysis")
            print("  [3] Both")
            soc_sub = input("Choose [1-3]: ").strip()
            analyzer = soc_mod.SOCTelemetryAnalyzer()
            if soc_sub in {"1", "3"}:
                ip = input("Enter IP address: ").strip()
                if ip:
                    print(json.dumps(await analyzer.check_ip_reputation(ip), indent=2))
            if soc_sub in {"2", "3"}:
                log_p = input("Enter log file path: ").strip()
                if log_p:
                    alerts = analyzer.analyze_log_file(log_p)
                    print(f"[+] Alerts found: {len(alerts)}")
            break

        print("[!] Invalid option. Try again.")

    ordered = reporter.triage_findings(findings)
    md_path, html_path = reporter.write_reports(
        report_dir,
        base_name=f"{label}_report",
        title=f"HawkPulse Report — {label}",
        findings=ordered,
        alerts=alerts,
    )
    ui_url = start_browser_ui(report_dir, port=8765)
    print(f"\n[+] Markdown Report: {md_path}")
    print(f"[+] HTML Report:     {html_path}")
    print(f"[+] Browser UI:      {ui_url}")


if __name__ == "__main__":
    asyncio.run(run_choice())
