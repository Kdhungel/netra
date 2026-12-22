"""ASCII banner and the project tagline."""

from __future__ import annotations

from rich.align import Align
from rich.panel import Panel
from rich.text import Text

from . import __version__
from .console import console

_ASCII = r"""
 _   _ _____ _____ _   _ ____      _
| \ | | ____|_   _| | | |  _ \    / \
|  \| |  _|   | | | |_| | |_) |  / _ \
| |\  | |___  | | |  _  |  _ <  / ___ \
|_| \_|_____| |_| |_| |_|_| \_\/_/   \_\
"""


def render_banner() -> None:
    art = Text(_ASCII, style="accent")
    subtitle = Text(
        f"offensive security toolkit · v{__version__} · network attacks + AI red-teaming",
        style="muted",
    )
    tagline = Text('"nethra" (नेत्र) — the eye that sees', style="info")
    body = Align.center(Text.assemble(art, "\n", subtitle, "\n", tagline))
    console.print(Panel(body, border_style="magenta", padding=(0, 2)))
