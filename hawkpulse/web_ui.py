"""
Optional FastAPI dashboard for viewing recon results and findings without
the CLI. Install with `pip install -e ".[web]"` and run:

    uvicorn hawkpulse.web_ui:app --reload

This is a thin read-only viewer over outputs/reports and outputs/telemetry —
it does not itself trigger any scanning or recon actions.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="HawkPulse Dashboard", description="Read-only viewer for reports and telemetry.")

REPORTS_DIR = Path("outputs/reports")
TELEMETRY_DIR = Path("outputs/telemetry")


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    reports = sorted(REPORTS_DIR.glob("*")) if REPORTS_DIR.exists() else []
    rows = "".join(f'<li><a href="/reports/{r.name}">{r.name}</a></li>' for r in reports)
    return f"""
    <html>
      <head><title>HawkPulse Dashboard</title></head>
      <body style="font-family: sans-serif; max-width: 800px; margin: 2rem auto;">
        <h1>HawkPulse Dashboard</h1>
        <h2>Reports</h2>
        <ul>{rows or '<li>No reports generated yet.</li>'}</ul>
        <h2>Telemetry</h2>
        <p><a href="/telemetry/summary">View today's request summary</a></p>
      </body>
    </html>
    """


@app.get("/reports/{filename}")
def get_report(filename: str) -> dict | str:
    path = REPORTS_DIR / filename
    if not path.exists() or REPORTS_DIR not in path.resolve().parents:
        raise HTTPException(status_code=404, detail="Report not found")
    if filename.endswith(".json"):
        return json.loads(path.read_text())
    return path.read_text()


@app.get("/telemetry/summary")
def telemetry_summary() -> dict:
    from hawkpulse.modules.soc_telemetry import TelemetryLogger

    logger = TelemetryLogger(log_dir=str(TELEMETRY_DIR))
    return logger.summarize_today()
