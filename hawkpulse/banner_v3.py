"""
Polished startup banner (v3), kept separate from banner.py / banner_v2.py.
Bigger block-letter ASCII art with a per-line color gradient, plus a
small info table (version, Python version, report output dir) rendered
underneath using rich.
"""

from __future__ import annotations

import sys

from rich.console import Console, Group
from rich.table import Table
from rich.text import Text
from rich.panel import Panel
from rich.align import Align

from hawkpulse import __version__

_LOGO_LINES = [
    "██   ██  █████  ██     ██ ██   ██ ██████  ██    ██ ██      ███████ ███████",
    "██   ██ ██   ██ ██     ██ ██  ██  ██   ██ ██    ██ ██      ██      ██     ",
    "███████ ███████ ██  █  ██ █████   ██████  ██    ██ ██      ███████ █████  ",
    "██   ██ ██   ██ ██ ███ ██ ██  ██  ██      ██    ██ ██           ██ ██     ",
    "██   ██ ██   ██  ███ ███  ██   ██ ██       ██████  ███████ ███████ ███████",
]

# One color per logo line, light -> dark for a simple top-to-bottom gradient.
_GRADIENT = ["#5eead4", "#2dd4bf", "#14b8a6", "#0d9488", "#0f766e"]


def _build_logo() -> Text:
    logo = Text()
    for line, color in zip(_LOGO_LINES, _GRADIENT):
        logo.append(line + "\n", style=f"bold {color}")
    return logo


def _build_info_table() -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", style="dim")
    table.add_column(style="white")
    table.add_row("Version", __version__)
    table.add_row("Python", sys.version.split()[0])
    table.add_row("Mode", "scope-gated recon & triage")
    return table


def print_banner() -> None:
    console = Console()
    logo = _build_logo()
    tagline = Align.center(Text("Scope-aware recon & triage toolkit", style="italic grey70"))
    info = Align.center(_build_info_table())

    body = Group(
        Align.center(logo),
        tagline,
        Text(""),
        info,
    )
    console.print(Panel(body, border_style="#14b8a6", padding=(1, 2)))


if __name__ == "__main__":
    print_banner()
  
