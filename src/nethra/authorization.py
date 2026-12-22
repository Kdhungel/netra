"""Authorized-use gate.

These techniques are illegal to run against networks and devices you do not
own or have explicit written permission to test. This module forces the user
to acknowledge that before any active tool runs. It is a deliberate,
non-skippable part of the UX — do not remove it.
"""

from __future__ import annotations

from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

from .console import console

NOTICE = (
    "nethra performs real network attacks (ARP/DNS spoofing, packet "
    "interception, traffic injection).\n\n"
    "Running these against networks, systems or people without explicit, "
    "written authorization is [err]illegal[/err] in most jurisdictions and "
    "can cause real harm.\n\n"
    "Only continue if [ok]all[/ok] of the following are true:\n"
    "  • You own the target network/devices, or hold written permission to test them.\n"
    "  • You are working inside an isolated lab or an authorized engagement.\n"
    "  • You accept full responsibility for how you use this tool."
)


def require_authorization(interactive: bool = True) -> bool:
    """Show the notice and require explicit consent.

    Returns True if the user accepted. In non-interactive mode the caller is
    expected to have passed an explicit ``--i-have-authorization`` style flag,
    which it signals by passing ``interactive=False``.
    """
    console.print(
        Panel(
            Text.from_markup(NOTICE),
            title="[title] AUTHORIZED USE ONLY [/title]",
            border_style="red",
            padding=(1, 2),
        )
    )
    if not interactive:
        console.print("[warn]Authorization asserted via command-line flag.[/warn]")
        return True

    answer = Prompt.ask(
        "[warn]Type [bold]I AGREE[/bold] to confirm you are authorized[/warn]",
        default="",
        show_default=False,
    )
    accepted = answer.strip().upper() == "I AGREE"
    if not accepted:
        console.print("[err]Authorization not given. Active tools are locked.[/err]")
    else:
        console.print("[ok]Authorization recorded for this session.[/ok]\n")
    return accepted
