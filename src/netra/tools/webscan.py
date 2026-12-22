"""Web-vulnerability probes — the detection phase (safe, not weaponised).

Sends crafted values into a URL's query parameters and reads the response to
*detect* four classic classes:

  * reflected XSS      — our marker comes back unescaped
  * error-based SQLi   — a lone quote triggers a database error message
  * path traversal     — `../../etc/passwd` returns a passwd-shaped body
  * open redirect      — a redirect-y param sends us to an external host

These are *detection* payloads: a harmless SVG marker, a single quote, a
read-only file-disclosure probe, and an out-of-band redirect marker. Netra never
escalates to a working exploit, and this only runs against authorized targets.

Every decision function (does this body contain a SQL error? is this reflected?)
is pure and unit-tested; only `_get` touches the network.
"""

from __future__ import annotations

import re
import secrets
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from . import expose

# ---- payloads / signatures ----------------------------------------------
def xss_payload(token: str) -> str:
    return f'"><svg/onload=1>{token}'


SQL_ERROR_SIGNS = [
    "you have an error in your sql syntax", "warning: mysql", "mysql_fetch",
    "supplied argument is not a valid mysql", "ora-0", "oracle error",
    "sqlstate", "unclosed quotation mark", "quoted string not properly terminated",
    "pg_query", "postgresql", "sqlite3.", "sqlite error", "odbc sql",
    "syntax error at or near",
]
_PASSWD_RE = re.compile(r"root:.*?:0:0:")
REDIRECT_PARAMS = ["url", "next", "redirect", "redirect_uri", "return", "returnurl",
                   "dest", "destination", "continue", "r", "u"]
REDIRECT_MARKER = "netra-oob.example"
TRAVERSAL = "../../../../../../../../etc/passwd"


@dataclass
class VulnResult:
    kind: str          # reflected-xss | sqli-error | path-traversal | open-redirect
    param: str
    severity: str
    evidence: str


# ---- pure detection ------------------------------------------------------
def reflects_payload(body: str, payload: str) -> bool:
    """True if the raw payload comes back verbatim (i.e. NOT html-escaped)."""
    return bool(payload) and payload in body


def sql_error_sign(body: str) -> str | None:
    low = body.lower()
    return next((s for s in SQL_ERROR_SIGNS if s in low), None)


def looks_like_passwd(body: str) -> bool:
    return bool(_PASSWD_RE.search(body))


def redirect_hit(location: str | None, marker: str = REDIRECT_MARKER) -> bool:
    if not location:
        return False
    ref = location if "//" in location else "//" + location
    try:
        return urlparse(ref, scheme="http").hostname == marker
    except ValueError:
        return False


def with_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[name] = value
    return urlunparse(parts._replace(query=urlencode(q)))


def target_params(url: str) -> list[str]:
    return [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]


# ---- network -------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # don't follow — we want to see Location
        return None


def _get(url: str, timeout: int = 8, follow: bool = True):
    """Return (status, headers_lower, body). (0, {}, '') on connection error."""
    handlers = [urllib.request.HTTPSHandler(context=expose._tls_context())]
    if not follow:
        handlers.insert(0, _NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": expose.USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(256 * 1024).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, body
    except urllib.error.HTTPError as exc:   # 3xx (no-follow) / 4xx / 5xx land here
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, ""
    except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
        return 0, {}, ""


# ---- orchestration -------------------------------------------------------
def scan(url: str, *, timeout: int = 8,
         on_progress: Callable[[str], None] | None = None) -> list[VulnResult]:
    results: list[VulnResult] = []
    params = target_params(url)

    for p in params:
        if on_progress:
            on_progress(f"testing parameter '{p}' …")
        # reflected XSS
        token = "NETRA" + secrets.token_hex(3)
        payload = xss_payload(token)
        _, _, body = _get(with_param(url, p, payload), timeout)
        if reflects_payload(body, payload):
            results.append(VulnResult("reflected-xss", p, expose.HIGH,
                                      "injected markup reflected unescaped"))
        # error-based SQLi
        _, _, body = _get(with_param(url, p, "'"), timeout)
        sign = sql_error_sign(body)
        if sign:
            results.append(VulnResult("sqli-error", p, expose.HIGH,
                                      f"database error leaked: {sign!r}"))
        # path traversal
        _, _, body = _get(with_param(url, p, TRAVERSAL), timeout)
        if looks_like_passwd(body):
            results.append(VulnResult("path-traversal", p, expose.HIGH,
                                      "/etc/passwd contents returned"))

    # open redirect — test redirect-y params (existing, else a common shortlist)
    redir = [p for p in params if p.lower() in REDIRECT_PARAMS] or REDIRECT_PARAMS[:5]
    for p in redir:
        if on_progress:
            on_progress(f"open-redirect check on '{p}' …")
        _, headers, _ = _get(with_param(url, p, f"https://{REDIRECT_MARKER}/"),
                             timeout, follow=False)
        if redirect_hit(headers.get("location")):
            results.append(VulnResult("open-redirect", p, expose.MEDIUM,
                                      f"redirects to {headers.get('location')}"))
    return results


def to_findings(results: list[VulnResult]) -> list:
    out = []
    for r in results:
        out.append(expose.Finding(
            "web-vuln", r.severity, f"{r.kind} via parameter '{r.param}'",
            r.evidence,
            "Validate/encode this parameter server-side (and use parameterised "
            "queries for SQL / an allowlist for redirects)."))
    return out


def to_markdown(url: str, results: list[VulnResult]) -> str:
    out = [f"# Web-vuln probes — {url}", "", f"- **Potential issues:** {len(results)}", "",
           "*Detection only — verify each before reporting.*", ""]
    if not results:
        out.append("Nothing detected by the probes run.")
        return "\n".join(out)
    out += ["| Severity | Kind | Parameter | Evidence |", "|---|---|---|---|"]
    for r in results:
        out.append(f"| {r.severity} | {r.kind} | {r.param} | {r.evidence} |")
    return "\n".join(out)


def print_results(url: str, results: list[VulnResult], console) -> None:
    if not results:
        console.print(f"[muted]No reflected-XSS / SQLi / traversal / open-redirect "
                      f"detected on {url}.[/muted] [muted](detection only)[/muted]")
        return
    console.print(f"[accent]{len(results)} potential issue(s) on {url}:[/accent]")
    sev_color = {"high": "err", "medium": "warn"}
    for r in results:
        c = sev_color.get(r.severity, "muted")
        console.print(f"  [{c}]{r.kind.upper()}[/{c}]  param '{r.param}' — {r.evidence}")
