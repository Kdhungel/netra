"""Content discovery — the enumeration phase for web targets.

Probes a target for paths that should not be reachable: version-control and
config leaks (`/.git/`, `/.env`), backups and DB dumps, admin panels, and info
files. This is the "someone left the door open" class of finding, and it is how
a lot of real sites get popped.

To avoid false positives from sites that answer 200 for everything (soft-404s),
it first fingerprints a known-bad random path and treats look-alike responses as
"not found". The decision logic is pure and unit-tested; only the requests touch
the network.
"""

from __future__ import annotations

import secrets
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin

from . import expose

# High-signal paths. Grouped by the kind of exposure for severity.
LEAK_PATHS = [  # source / secret leaks — the worst
    "/.git/config", "/.git/HEAD", "/.svn/entries", "/.env", "/.env.local",
    "/.env.backup", "/config.php.bak", "/wp-config.php.bak", "/.htpasswd",
    "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/.DS_Store",
    "/phpinfo.php", "/info.php",
]
PANEL_PATHS = [  # admin / management surfaces
    "/admin/", "/administrator/", "/wp-admin/", "/wp-login.php", "/phpmyadmin/",
    "/adminer.php", "/manager/html", "/actuator", "/actuator/health",
    "/server-status", "/console", "/debug",
]
INFO_PATHS = [  # informational — low severity
    "/robots.txt", "/sitemap.xml", "/README.md", "/CHANGELOG.md",
    "/.well-known/security.txt", "/swagger-ui.html", "/graphql", "/api/",
    "/web.config", "/crossdomain.xml",
]
WORDLIST = LEAK_PATHS + PANEL_PATHS + INFO_PATHS

# statuses that mean "this path resolves to something" (vs a 404)
PRESENT_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403}


@dataclass
class DirResult:
    path: str
    status: int
    severity: str
    note: str = ""


@dataclass
class DirReport:
    """The outcome of a content-discovery scan. Tracks how many probes ran and
    how many could not connect, so an unreachable host is reported as a failed
    run rather than a clean 'nothing found'."""
    base_url: str
    results: list[DirResult] = field(default_factory=list)
    attempted: int = 0            # probes we tried
    failed: int = 0               # probes that could not connect

    @property
    def completed(self) -> int:
        return self.attempted - self.failed

    @property
    def all_failed(self) -> bool:
        """Every probe failed to connect — the scan did not run, so its empty
        result list must not be read as 'clean'."""
        return self.attempted > 0 and self.completed == 0


# --------------------------------------------------------------------------
# Pure logic — no network
# --------------------------------------------------------------------------

def path_severity(path: str) -> str:
    if path in LEAK_PATHS:
        return expose.HIGH
    if path in PANEL_PATHS:
        return expose.MEDIUM
    return expose.INFO


def status_note(status: int) -> str:
    if status in (401, 403):
        return "exists but access-controlled"
    if status in (301, 302, 307, 308):
        return "redirects (exists)"
    return "reachable"


def is_present(status: int, length: int,
               base_status: int, base_len: int) -> bool:
    """Decide whether a probe found something real, given the soft-404 baseline.

    A response that matches the baseline's status and ~length is treated as the
    site's generic 'not found' page, not a hit.
    """
    if status not in PRESENT_STATUSES:
        return False
    if status == base_status and abs(length - base_len) <= 64:
        return False  # looks like the soft-404 page
    return True


# --------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------

def _probe(url: str, timeout: int) -> tuple[int, int]:
    """Return (status, body_length). (0, 0) on connection error."""
    req = urllib.request.Request(url, headers={"User-Agent": expose.USER_AGENT})
    try:
        with expose.open_url(req, timeout) as resp:
            return resp.status, len(resp.read(4096))
    except urllib.error.HTTPError as exc:  # 404/403/etc. carry the status we want
        return exc.code, 0
    except (urllib.error.URLError, OSError, ValueError):
        return 0, 0


def baseline(base_url: str, timeout: int = 8) -> tuple[int, int]:
    """Fingerprint a known-bad random path to detect soft-404 behaviour."""
    rnd = "/netra-404-" + secrets.token_hex(6)
    return _probe(urljoin(base_url, rnd), timeout)


def scan(base_url: str, paths: list[str] | None = None, *, timeout: int = 8,
         workers: int = 40,
         on_progress: Callable[[int, int, str], None] | None = None) -> DirReport:
    """Probe each path under *base_url* and return a `DirReport` with the hits and
    a count of probes that could not connect."""
    paths = paths or WORDLIST
    if not base_url.endswith("/"):
        base_url += "/"
    base_status, base_len = baseline(base_url, timeout)

    def check(path: str):
        status, length = _probe(urljoin(base_url, path.lstrip("/")), timeout)
        connected = status != 0   # 0 is our connection-error sentinel
        hit = None
        if is_present(status, length, base_status, base_len):
            hit = DirResult(path, status, path_severity(path), status_note(status))
        return connected, hit

    report = DirReport(base_url=base_url, attempted=len(paths))
    results: list[DirResult] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(paths))) as ex:
        futs = {ex.submit(check, p): p for p in paths}
        done = 0
        for fut in as_completed(futs):
            done += 1
            if on_progress:
                on_progress(done, len(paths), futs[fut])
            connected, r = fut.result()
            if not connected:
                report.failed += 1
            if r:
                results.append(r)
    report.results = sorted(results, key=lambda r: (expose.severity_rank(r.severity), r.path))
    return report


def to_findings(results: list[DirResult]) -> list:
    """Turn hits into expose.Finding objects for the assessment report."""
    out = []
    for r in results:
        out.append(expose.Finding(
            "content", r.severity, f"Exposed path: {r.path} ({r.status}, {r.note})",
            "A sensitive path is reachable from outside.",
            "Remove it, block it, or require authentication."))
    return out


def to_markdown(report: DirReport) -> str:
    out = [f"# Content discovery — {report.base_url}", ""]
    if report.all_failed:
        out += [f"**Test failed to run — every request failed to connect "
                f"({report.failed}/{report.attempted}).** No result; the host may be "
                f"unreachable.", ""]
        return "\n".join(out)
    out += [f"- **Paths found:** {len(report.results)}",
            f"- **Requests that failed to connect:** {report.failed}/{report.attempted}", ""]
    if not report.results:
        out.append("No interesting paths found.")
        return "\n".join(out)
    out += ["| Severity | Status | Path | Note |", "|---|---|---|---|"]
    for r in report.results:
        out.append(f"| {r.severity} | {r.status} | {r.path} | {r.note} |")
    return "\n".join(out)


def print_results(report: DirReport, console) -> None:
    if report.all_failed:
        console.print(f"[err]Test failed to run — every request to {report.base_url} "
                      f"failed to connect ({report.failed}/{report.attempted}). "
                      f"No result.[/err]")
        return
    tail = (f"  [muted]({report.failed}/{report.attempted} requests failed to "
            f"connect)[/muted]" if report.failed else "")
    if not report.results:
        console.print(f"[muted]No interesting paths found on {report.base_url}.[/muted]" + tail)
        return
    console.print(f"[accent]{len(report.results)} path(s) found on "
                  f"{report.base_url}:[/accent]" + tail)
    sev_color = {"high": "err", "medium": "warn", "info": "muted"}
    for r in report.results:
        c = sev_color.get(r.severity, "muted")
        console.print(f"  [{c}]{r.status}[/{c}]  {r.path}  [muted]({r.note})[/muted]")
