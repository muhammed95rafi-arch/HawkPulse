"""
Alternate local report viewer (v2), kept separate from web_ui.py.
Minimal stdlib-only HTTP server (no FastAPI dependency) that serves the
most recent HTML report and lists everything in outputs/reports/.

Usage:
    python -m hawkpulse.web_ui_v2

Note: the "/file?name=..." links generated below are not currently wired
to a handler — only "/latest" and the listing page ("/") are handled, so
clicking a non-"latest" link will just redisplay the listing. If you want
per-file serving, add an elif self.path.startswith("/file") branch that
parses the name query param and reads base / name (with a check that the
resolved path stays inside base_dir, to avoid path traversal).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def serve_localhost(report_dir: str = "outputs/reports", port: int = 8765) -> None:
    base = Path(report_dir)
    base.mkdir(parents=True, exist_ok=True)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            html_reports = sorted(base.glob("*.html"), reverse=True)
            if self.path == "/latest" and html_reports:
                content = html_reports[0].read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(content)
                return

            links = "".join(
                f'<li><a href="/file?name={f.name}">{f.name}</a></li>'
                for f in sorted(base.glob("*"), reverse=True)
            )
            page = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>HawkPulse Local Console</title></head>
<body>
  <h1>HawkPulse Localhost Console</h1>
  <p><a href="/latest">Open Latest HTML Report</a></p>
  <h2>Generated Artifacts</h2>
  <ul>{links or "<li>No reports generated yet.</li>"}</ul>
</body></html>""".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Serving HawkPulse UI at http://127.0.0.1:{port}")
    server.serve_forever()


if __name__ == "__main__":
    serve_localhost()
