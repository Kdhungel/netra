"""Shared Rich console and small UI helpers."""

from __future__ import annotations

import platform

from rich.console import Console
from rich.theme import Theme

THEME = Theme(
    {
        "ok": "bold green",
        "warn": "bold yellow",
        "err": "bold red",
        "info": "cyan",
        "accent": "bold magenta",
        "muted": "grey62",
        "title": "bold white on magenta",
    }
)

console = Console(theme=THEME)


def is_linux() -> bool:
    return platform.system() == "Linux"


def is_root() -> bool:
    try:
        import os

        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False
