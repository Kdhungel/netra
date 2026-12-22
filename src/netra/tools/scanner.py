"""ARP network scanner.

Sends ARP "who-has" requests to every address in a range and lists the hosts
that answer, with their MAC address and best-effort vendor. This is a passive
discovery technique (you are only asking "who is here?"), but it still needs
raw-socket privileges, so run it as root/Administrator.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import scapy.all as scapy

from ..console import console


@dataclass
class Host:
    ip: str
    mac: str
    vendor: str = ""


def _validate_range(target: str) -> str:
    """Accept an IP or CIDR; raise ValueError with a friendly message."""
    try:
        if "/" in target:
            ipaddress.ip_network(target, strict=False)
        else:
            ipaddress.ip_address(target)
    except ValueError as exc:  # noqa: PERF203 - clarity over speed
        raise ValueError(
            f"'{target}' is not a valid IP or CIDR range (e.g. 192.168.1.0/24)."
        ) from exc
    return target


def _lookup_vendor(mac: str) -> str:
    try:
        return scapy.conf.manufdb._get_manuf(mac)  # type: ignore[attr-defined]
    except Exception:
        return ""


def scan(target: str, timeout: int = 2, verbose: bool = False) -> list[Host]:
    """Scan *target* (IP or CIDR) and return the hosts that responded."""
    _validate_range(target)
    arp_request = scapy.ARP(pdst=target)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    answered = scapy.srp(broadcast / arp_request, timeout=timeout, verbose=verbose)[0]

    hosts: list[Host] = []
    for _sent, received in answered:
        hosts.append(
            Host(ip=received.psrc, mac=received.hwsrc, vendor=_lookup_vendor(received.hwsrc))
        )
    hosts.sort(key=lambda h: tuple(int(p) for p in h.ip.split(".")) if h.ip.count(".") == 3 else (0,))
    return hosts


def print_results(hosts: list[Host]) -> None:
    from rich.table import Table

    if not hosts:
        console.print("[warn]No hosts responded. Check the range, your interface, and privileges.[/warn]")
        return

    table = Table(title=f"Discovered hosts ({len(hosts)})", border_style="magenta")
    table.add_column("IP address", style="info", no_wrap=True)
    table.add_column("MAC address", style="ok", no_wrap=True)
    table.add_column("Vendor", style="muted")
    for h in hosts:
        table.add_row(h.ip, h.mac, h.vendor or "—")
    console.print(table)
