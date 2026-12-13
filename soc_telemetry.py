"""
SOC telemetry module: durable, append-only audit trail of every request
HawkPulse makes. This is what backs the "methodology" section of a bounty
report and is the defense-in-depth layer that loudly flags anything that
was ever logged with an out-of-scope verdict (which should never happen
if upstream modules call scope.assert_authorized correctly).
"""

from __future__ import annotations

import logging
import warnings
from datetime import datetime, timezone
from pathlib import Path

from hawkpulse.core.models import RequestLogEntry

logger = logging.getLogger("hawkpulse.soc_telemetry")


class TelemetryLogger:
    def __init__(self, log_dir: str, log_level: str = "INFO") -> None:
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        logger.setLevel(log_level)
        self._buffer: list[RequestLogEntry] = []

    def _log_file_for_today(self) -> Path:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self.log_dir / f"requests-{today}.ndjson"

    def log_request(self, entry: RequestLogEntry) -> None:
        if entry.scope_verdict == "out_of_scope":
            warnings.warn(
                f"TelemetryLogger received a request entry marked out_of_scope "
                f"for url={entry.url!r}. This should never happen — an upstream "
                f"module skipped its scope.assert_authorized() check.",
                UserWarning,
                stacklevel=2,
            )
            logger.error("OUT-OF-SCOPE REQUEST LOGGED: %s", entry.url)

        self._buffer.append(entry)
        if len(self._buffer) >= 50:
            self.flush()

    def flush(self) -> None:
        if not self._buffer:
            return
        log_file = self._log_file_for_today()
        with log_file.open("a") as f:
            for entry in self._buffer:
                f.write(entry.model_dump_json() + "\n")
        self._buffer.clear()

    def summarize_today(self) -> dict:
        """Quick counts for a run's end-of-session summary."""
        log_file = self._log_file_for_today()
        if not log_file.exists():
            return {"total_requests": 0, "by_module": {}, "out_of_scope_attempts": 0}

        total = 0
        by_module: dict[str, int] = {}
        out_of_scope = 0
        for line in log_file.read_text().splitlines():
            import json

            row = json.loads(line)
            total += 1
            by_module[row["module"]] = by_module.get(row["module"], 0) + 1
            if row["scope_verdict"] == "out_of_scope":
                out_of_scope += 1

        return {
            "total_requests": total,
            "by_module": by_module,
            "out_of_scope_attempts": out_of_scope,
        }

    def __del__(self) -> None:
        try:
            self.flush()
        except Exception:
            pass
