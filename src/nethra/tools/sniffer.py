"""HTTP packet sniffer.

Captures HTTP requests on an interface and prints requested URLs, plus any
credential-looking form data sent in clear text. This demonstrates exactly why
plain HTTP is unsafe — on a modern HTTPS site you will (correctly) see nothing
readable.

Modernisation note: the original 2022 version depended on the long-dead
``scapy_http`` package. Scapy ships native HTTP layers now, so we load them
with ``scapy.load_layer("http")`` instead.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import scapy.all as scapy

from ..console import console

# Native HTTP support (replaces the dead `scapy_http` dependency).
scapy.load_layer("http")
from scapy.layers.http import HTTPRequest  # noqa: E402  (must come after load_layer)

_CRED_KEYWORDS = (
    "username",
    "uname",
    "user",
    "login",
    "email",
    "password",
    "pass",
    "passwd",
    "pwd",
)


@dataclass
class SniffStats:
    urls: int = 0
    creds: int = 0
    captured_urls: list[str] = field(default_factory=list)


def _extract_url(packet) -> str:
    http = packet[HTTPRequest]
    host = (http.Host or b"").decode(errors="replace")
    path = (http.Path or b"").decode(errors="replace")
    return host + path


def _extract_credentials(packet) -> str | None:
    if not packet.haslayer(scapy.Raw):
        return None
    load = packet[scapy.Raw].load.decode(errors="replace").lower()
    if any(k in load for k in _CRED_KEYWORDS):
        return packet[scapy.Raw].load.decode(errors="replace")
    return None


def sniff(interface: str, packet_count: int = 0) -> SniffStats:
    """Sniff HTTP on *interface*. ``packet_count=0`` means run until Ctrl+C."""
    stats = SniffStats()

    def handle(packet) -> None:
        if not packet.haslayer(HTTPRequest):
            return
        url = _extract_url(packet)
        stats.urls += 1
        stats.captured_urls.append(url)
        console.print(f"[accent][+] URL[/accent] [info]{url}[/info]")
        creds = _extract_credentials(packet)
        if creds:
            stats.creds += 1
            console.print(f"[err][!] Possible credentials:[/err] {creds}")

    console.print(f"[info]Sniffing HTTP on [bold]{interface}[/bold] — Ctrl+C to stop.[/info]")
    try:
        scapy.sniff(iface=interface, store=False, prn=handle, count=packet_count)
    except KeyboardInterrupt:
        pass
    console.print(
        f"\n[ok]Done.[/ok] URLs: [bold]{stats.urls}[/bold]  ·  "
        f"credential hits: [bold]{stats.creds}[/bold]"
    )
    return stats
