"""Port & service scanner — the recon phase.

A TCP **connect** scan (full three-way handshake, so no root/raw sockets needed
— works on any OS) that finds listening services, grabs their banners, and pulls
out a product + version where it can. Those versions feed straight into the CVE
lookup in :mod:`netra.tools.expose`, so recon flows into vulnerability analysis
the way a real assessment does.

The parsing (port spec, service guess, banner → version) is pure and testable;
only the socket code touches the network.
"""

from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable

from . import expose

# A compact "top ports" set — the services worth looking at first.
COMMON_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "smtp-sub",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt", 9200: "elasticsearch", 27017: "mongodb",
}

HTTP_PORTS = {80, 3000, 8000, 8080, 8888}
# services that are a red flag when reachable from outside
SENSITIVE_SERVICES = {"mysql", "postgresql", "mssql", "redis", "mongodb",
                      "elasticsearch", "oracle", "vnc", "rdp", "telnet"}


@dataclass
class PortResult:
    port: int
    state: str            # "open"
    service: str
    banner: str = ""
    product: str = ""
    version: str = ""

    @property
    def sensitive(self) -> bool:
        return self.service in SENSITIVE_SERVICES


# --------------------------------------------------------------------------
# Pure parsing — no network
# --------------------------------------------------------------------------

def parse_ports(spec: str | None) -> list[int]:
    """'22,80,443' | '1-1024' | 'top'/'' -> a sorted list of port numbers."""
    if not spec or spec.strip().lower() in ("top", "common"):
        return sorted(COMMON_PORTS)
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if not (a.strip().isdigit() and b.strip().isdigit()):
                raise ValueError(f"bad port range: {part!r}")
            out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
        else:
            raise ValueError(f"bad port: {part!r}")
    ports = sorted(p for p in out if 0 < p < 65536)
    if not ports:
        raise ValueError("no valid ports in spec")
    return ports


def guess_service(port: int) -> str:
    return COMMON_PORTS.get(port, "unknown")


def banner_product(banner: str) -> tuple[str, str] | None:
    """Pull a (product, version) from a service banner, when one is present.

    'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3'            -> ('openssh', '8.9p1')
    an HTTP response with 'Server: nginx/1.18.0' -> ('nginx', '1.18.0')
    """
    if not banner:
        return None
    m = re.search(r"OpenSSH[_/]([0-9][\w.]*)", banner)
    if m:
        return ("openssh", m.group(1))
    if "HTTP/" in banner:
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                prods = expose.parse_server_header(line.split(":", 1)[1].strip())
                if prods:
                    return prods[0]
    return None


def products(results: list[PortResult]) -> list[tuple[str, str]]:
    """The (name, version) pairs worth sending to the CVE lookup."""
    seen, out = set(), []
    for r in results:
        if r.product and r.version and (r.product, r.version) not in seen:
            seen.add((r.product, r.version))
            out.append((r.product, r.version))
    return out


# --------------------------------------------------------------------------
# Network — thin
# --------------------------------------------------------------------------

def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult | None:
    """Connect to one port. Returns a PortResult if open, else None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = ""
            try:
                if port in HTTP_PORTS:
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                banner = s.recv(256).decode("latin-1", "replace").strip()
            except OSError:
                pass
    except (OSError, OverflowError, ValueError):
        return None
    prod = banner_product(banner) or ("", "")
    return PortResult(port, "open", guess_service(port), banner, prod[0], prod[1])


def scan_host(host: str, ports: list[int] | None = None, *, timeout: float = 1.0,
              workers: int = 100,
              on_progress: Callable[[int, int], None] | None = None) -> list[PortResult]:
    """Concurrently connect-scan *host* across *ports*. Returns open ports only."""
    ports = ports or parse_ports("top")
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(ports))) as ex:
        futs = {ex.submit(scan_port, host, p, timeout): p for p in ports}
        done = 0
        for fut in as_completed(futs):
            done += 1
            if on_progress:
                on_progress(done, len(ports))
            r = fut.result()
            if r:
                results.append(r)
    return sorted(results, key=lambda r: r.port)


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def to_markdown(host: str, results: list[PortResult]) -> str:
    out = [f"# Port scan — {host}", "", f"- **Open ports:** {len(results)}", ""]
    if not results:
        out.append("No open ports found (or the host is unreachable).")
        return "\n".join(out)
    out += ["| Port | Service | Version | Banner |", "|---|---|---|---|"]
    for r in results:
        ver = f"{r.product} {r.version}".strip() or "—"
        flag = " ⚠️ exposed" if r.sensitive else ""
        out.append(f"| {r.port}{flag} | {r.service} | {ver} | "
                   f"{(r.banner[:60] + '…') if len(r.banner) > 60 else r.banner} |")
    return "\n".join(out)


def print_results(host: str, results: list[PortResult], console) -> None:
    if not results:
        console.print(f"[muted]No open ports found on {host} "
                      f"(or the host is unreachable).[/muted]")
        return
    console.print(f"[accent]{len(results)} open port(s) on {host}:[/accent]")
    for r in results:
        ver = f"  [muted]{r.product} {r.version}[/muted]" if r.product else ""
        flag = "  [err](exposed service)[/err]" if r.sensitive else ""
        console.print(f"  [ok]{r.port:>5}[/ok]/tcp  {r.service}{ver}{flag}")
