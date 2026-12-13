"""
Alternate loader (v2), kept separate from core/loader.py. Generic helper
for reading line-based wordlists and JSON payload files from a base
data directory.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class PayloadLoader:
    def __init__(self, base_dir: str | Path = "data") -> None:
        self.base_dir = Path(base_dir)

    def load_lines(self, relative_path: str) -> list[str]:
        path = self.base_dir / relative_path
        if not path.exists():
            return []
        lines: list[str] = []
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                lines.append(cleaned)
        return lines

    def load_json(self, relative_path: str, default: Any = None) -> Any:
        path = self.base_dir / relative_path
        if not path.exists():
            return [] if default is None else default
        return json.loads(path.read_text(encoding="utf-8"))
