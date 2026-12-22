"""Helpers shared by the NetfilterQueue-based tools (Linux only)."""

from __future__ import annotations

from ..console import is_linux


class UnsupportedPlatform(RuntimeError):
    """Raised when a Linux/NetfilterQueue tool is run elsewhere."""


def require_nfqueue():
    """Import NetfilterQueue, or raise a clear, friendly error.

    These tools hook Linux's netfilter stack via iptables + NFQUEUE, so they
    only work on Linux (Kali recommended) running as root. Importing is lazy so
    that ``nethra`` still installs and runs its UI / Learn / scanner parts on
    macOS and Windows.
    """
    if not is_linux():
        raise UnsupportedPlatform(
            "This tool rewrites live traffic via Linux netfilter (iptables + "
            "NFQUEUE) and only runs on Linux as root. Use a Kali VM for the "
            "active lab. The TUI, Learn mode and scanner work on your current OS."
        )
    try:
        from netfilterqueue import NetfilterQueue  # type: ignore
    except ImportError as exc:
        raise UnsupportedPlatform(
            "NetfilterQueue is not installed. On Debian/Kali:\n"
            "  sudo apt install build-essential python3-dev libnetfilter-queue-dev\n"
            "  pip install NetfilterQueue"
        ) from exc
    return NetfilterQueue
