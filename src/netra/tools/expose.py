"""Exposure scanner — blackbox, external recon + hygiene assessment.

Point it at a URL you own (``netra expose https://my-site --i-am-authorized``)
and it looks at what the server *discloses from the outside*: the software and
versions it advertises, missing security headers, weak TLS, and obvious
information leaks. It never reads your source or configs — it only sends HTTP(S)
requests and reads the responses, exactly like an external attacker would.

Design: the analysis is pure and offline (header parsing, disclosure checks).
The two things that reach the network or an LLM — CVE lookup and the plain-English
remediation plan — are *injected*, so the core is deterministic and unit-testable
and degrades gracefully when offline.
"""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlparse

# A generic, non-identifying User-Agent. We never send the operator's identity.
USER_AGENT = "Netra/1.0 (+security-exposure-scanner)"

# severities, high → low, with a rank for sorting
CRITICAL, HIGH, MEDIUM, LOW, INFO = "critical", "high", "medium", "low", "info"
SEVERITIES = (CRITICAL, HIGH, MEDIUM, LOW, INFO)   # worst → least, for counts/ordering
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def severity_rank(sev: str) -> int:
    return _SEV_RANK.get(sev, 99)


_GRADE_LETTERS = {0: "F", 1: "D", 2: "C", 3: "B", 4: "A"}


def grade_letter(findings: list) -> str:
    """Coarse A–F headline grade from the worst finding (A when there are none)."""
    worst = min((severity_rank(f.severity) for f in findings), default=4)
    return _GRADE_LETTERS[worst]


@dataclass
class Finding:
    category: str          # "headers" | "disclosure" | "tls" | "cve"
    severity: str
    title: str
    detail: str
    recommendation: str = ""


@dataclass
class CVE:
    id: str
    severity: str
    summary: str
    url: str = ""


@dataclass
class ExposureReport:
    url: str
    final_url: str = ""
    status: int | None = None
    products: list[tuple[str, str]] = field(default_factory=list)  # (name, version)
    findings: list[Finding] = field(default_factory=list)
    cves: list[CVE] = field(default_factory=list)
    advice: str = ""
    error: str = ""

    @property
    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: severity_rank(f.severity))

    @property
    def grade(self) -> str:
        """A coarse A–F letter from the worst finding, for a quick headline."""
        return "?" if self.error else grade_letter(self.findings)


# --------------------------------------------------------------------------
# Pure analysis — no network, fully unit-testable
# --------------------------------------------------------------------------

def _split_product(token: str) -> tuple[str, str] | None:
    """'nginx/1.18.0' -> ('nginx', '1.18.0'); 'PHP/8.1.2' -> ('php', '8.1.2')."""
    token = token.strip()
    if "/" not in token:
        return None
    name, _, ver = token.partition("/")
    name = name.strip().lower()
    ver = ver.strip()
    # a version must start with a digit, else it is not a version we can match
    if not name or not ver or not ver[0].isdigit():
        return None
    return (name, ver)


def parse_server_header(value: str) -> list[tuple[str, str]]:
    """Parse a ``Server`` header into (product, version) pairs.

    'Apache/2.4.41 (Ubuntu)' -> [('apache', '2.4.41')]
    'nginx/1.18.0 (Ubuntu)'  -> [('nginx', '1.18.0')]
    """
    out: list[tuple[str, str]] = []
    for token in value.split():
        if token.startswith("("):  # distro / comment token, skip
            continue
        p = _split_product(token)
        if p:
            out.append(p)
    return out


def parse_powered_by(value: str) -> tuple[str, str] | None:
    """Parse ``X-Powered-By: PHP/8.1.2`` -> ('php', '8.1.2'). This is the classic
    PHP-version leak that lets an attacker look you up in a CVE database."""
    return _split_product(value)


def fingerprint(headers: dict[str, str], body: str = "") -> list[tuple[str, str]]:
    """Collect every (product, version) the response advertises."""
    products: list[tuple[str, str]] = []
    if headers.get("server"):
        products += parse_server_header(headers["server"])
    pb = headers.get("x-powered-by")
    if pb:
        p = parse_powered_by(pb)
        if p:
            products.append(p)
    # de-dupe, keep order
    seen, uniq = set(), []
    for p in products:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


_SECURITY_HEADERS = [
    ("strict-transport-security", HIGH, "HSTS not set",
     "Without HSTS a network attacker can downgrade visitors to plain HTTP (sslstrip).",
     "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("content-security-policy", MEDIUM, "No Content-Security-Policy",
     "A CSP is the main defence that contains cross-site scripting (XSS).",
     "Add a Content-Security-Policy header, starting with default-src 'self'."),
    ("x-frame-options", MEDIUM, "No X-Frame-Options / frame-ancestors",
     "The page can be framed by an attacker for clickjacking.",
     "Add X-Frame-Options: DENY (or a CSP frame-ancestors directive)."),
    ("x-content-type-options", LOW, "No X-Content-Type-Options",
     "Browsers may MIME-sniff responses, enabling some content-type attacks.",
     "Add X-Content-Type-Options: nosniff"),
    ("referrer-policy", LOW, "No Referrer-Policy",
     "Full URLs may leak to third parties via the Referer header.",
     "Add Referrer-Policy: strict-origin-when-cross-origin"),
]


def check_security_headers(headers: dict[str, str], is_https: bool) -> list[Finding]:
    findings = []
    for name, sev, title, detail, rec in _SECURITY_HEADERS:
        if name == "strict-transport-security" and not is_https:
            continue  # HSTS is meaningless on plain HTTP
        if name not in headers:
            findings.append(Finding("headers", sev, title, detail, rec))
    return findings


def check_disclosure(headers: dict[str, str], body: str = "") -> list[Finding]:
    """Information the server leaks that helps an attacker target it."""
    findings = []
    if headers.get("server") and any(c.isdigit() for c in headers["server"]):
        findings.append(Finding(
            "disclosure", LOW, "Server version disclosed",
            f"Server: {headers['server']} — the exact version narrows CVE search for an attacker.",
            "Minimise the Server banner (e.g. nginx: server_tokens off; Apache: ServerTokens Prod)."))
    if headers.get("x-powered-by"):
        findings.append(Finding(
            "disclosure", LOW, "X-Powered-By disclosed",
            f"X-Powered-By: {headers['x-powered-by']} — reveals your application stack/version.",
            "Remove it (PHP: expose_php = Off)."))
    for h in ("x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if headers.get(h):
            findings.append(Finding(
                "disclosure", LOW, f"{h} disclosed",
                f"{h}: {headers[h]} — reveals framework version.",
                f"Suppress the {h} response header."))
    if body and "<title>Index of /" in body or "Index of /</title>" in (body or ""):
        findings.append(Finding(
            "disclosure", MEDIUM, "Directory listing enabled",
            "The server returned an auto-generated directory index, exposing file names.",
            "Disable auto-indexing (nginx: autoindex off; Apache: Options -Indexes)."))
    return findings


def check_cookies(headers_multi: list[tuple[str, str]], is_https: bool) -> list[Finding]:
    """Flag Set-Cookie values missing Secure/HttpOnly."""
    findings = []
    for name, value in headers_multi:
        if name.lower() != "set-cookie":
            continue
        low = value.lower()
        cookie_name = value.split("=", 1)[0].strip()
        missing = []
        if is_https and "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if missing:
            findings.append(Finding(
                "headers", LOW, f"Cookie '{cookie_name}' missing {', '.join(missing)}",
                "Session cookies without these flags can be stolen via plain HTTP or JavaScript.",
                f"Set the {' and '.join(missing)} attribute(s) on this cookie."))
    return findings


def evaluate_tls(protocol: str | None, not_after: datetime | None,
                 verify_failed: bool = False, now: datetime | None = None) -> list[Finding]:
    """Grade a TLS protocol version and certificate expiry. Pure: times are passed in."""
    findings = []
    now = now or datetime.now(timezone.utc)
    if verify_failed:
        findings.append(Finding(
            "tls", HIGH, "TLS certificate did not verify",
            "The certificate chain failed validation against a current CA bundle — "
            "untrusted or incomplete chain, self-signed, expired, or wrong hostname. "
            "Browsers will warn or block visitors.",
            "Serve a complete, valid chain from a trusted CA (e.g. Let's Encrypt) "
            "that covers this exact hostname."))
    if protocol:
        weak = {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
        if protocol in weak:
            findings.append(Finding(
                "tls", HIGH, f"Weak TLS protocol: {protocol}",
                f"{protocol} is deprecated and broken; modern clients reject it.",
                "Disable everything below TLS 1.2; prefer TLS 1.3."))
    if not_after:
        days = (not_after - now).days
        if days < 0:
            findings.append(Finding(
                "tls", HIGH, "TLS certificate expired",
                f"The certificate expired {-days} day(s) ago.",
                "Renew the certificate now (consider auto-renewal, e.g. certbot)."))
        elif days < 14:
            findings.append(Finding(
                "tls", MEDIUM, "TLS certificate expiring soon",
                f"The certificate expires in {days} day(s).",
                "Renew it and automate renewal so it cannot lapse."))
    return findings


# --------------------------------------------------------------------------
# Network — thin, side-effecting; kept out of the pure core above
# --------------------------------------------------------------------------

def _headers_to_dict(msg) -> dict[str, str]:
    """http.client message -> lowercased dict (last value wins for duplicates)."""
    out: dict[str, str] = {}
    for k, v in msg.items():
        out[k.lower()] = v
    return out


def tls_context() -> ssl.SSLContext:
    """A verifying TLS context that uses certifi's CA bundle when available.

    Python does not read the macOS/Windows system trust store, so a stock install
    often cannot verify *any* HTTPS site ("unable to get local issuer certificate").
    certifi ships a current CA bundle (already present via mitmproxy) and fixes that.
    """
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    return ctx


def unverified_context() -> ssl.SSLContext:
    """A context that skips certificate verification — only used to still read what
    a server serves when its certificate fails to verify (the failure is reported
    as a finding, not silently ignored)."""
    return ssl._create_unverified_context()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A handler that does not follow redirects, so callers can inspect Location."""
    def redirect_request(self, *args, **kwargs):
        return None


def open_url(req: urllib.request.Request, timeout: int, follow: bool = True):
    """Open *req*, verifying the certificate, and on a verification failure retry
    once without verification. The single place this fallback lives, shared by every
    HTTP probe. Returns the response object (the caller closes it). HTTP errors
    (4xx/5xx and un-followed 3xx) propagate so the caller can read the status."""
    def opener(verify: bool):
        handlers = [urllib.request.HTTPSHandler(
            context=tls_context() if verify else unverified_context())]
        if not follow:
            handlers.insert(0, _NoRedirect())
        return urllib.request.build_opener(*handlers)

    try:
        return opener(verify=True).open(req, timeout=timeout)
    except urllib.error.URLError as exc:
        if isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError):
            return opener(verify=False).open(req, timeout=timeout)
        raise


def fetch(url: str, timeout: int = 10):
    """GET *url*, following redirects. A certificate that fails verification is not
    fatal for a blackbox scan: :func:`open_url` retries without verification so we
    can still read what the server serves (the bad cert is reported separately by
    the TLS check). Returns (status, headers_dict, headers_multi, body, final_url)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with open_url(req, timeout) as resp:
        raw = resp.read(512 * 1024)  # cap body; we only need headers + a sniff
        body = raw.decode("utf-8", "replace")
        multi = list(resp.headers.items())
        return resp.status, _headers_to_dict(resp.headers), multi, body, resp.geturl()


def probe_tls(host: str, port: int = 443, timeout: int = 10):
    """Return (protocol_version, not_after_datetime, verify_failed). Best-effort;
    (None, None, False) when the host can't be reached at all."""
    def handshake(ctx):
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version(), ssock.getpeercert()

    verify_failed = False
    try:
        proto, cert = handshake(tls_context())
    except ssl.SSLCertVerificationError:
        verify_failed = True
        try:  # still read the protocol so we can grade it (the cert won't be available)
            proto, cert = handshake(unverified_context())
        except Exception:
            return None, None, True
    except Exception:
        return None, None, False
    not_after = None
    if cert and cert.get("notAfter"):
        try:
            not_after = datetime.strptime(
                cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            not_after = None
    return proto, not_after, verify_failed


def nvd_cve_lookup(product: str, version: str, timeout: int = 8) -> list[CVE]:
    """Best-effort candidate-CVE lookup against the public NVD API (no key needed).

    Keyword search is broad, so results are *candidates to verify*, not a verdict.
    Any failure (offline, rate-limited) returns [] — the scan still succeeds.
    """
    import json
    from urllib.parse import urlencode
    q = urlencode({"keywordSearch": f"{product} {version}",
                   "keywordExactMatch": "", "resultsPerPage": "5"})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{q}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
    except Exception:
        return []
    return parse_nvd(data)


def parse_nvd(data: dict) -> list[CVE]:
    """Pure parser for an NVD 2.0 response -> list[CVE]. Unit-testable."""
    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id", "")
        if not cid:
            continue
        summary = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                summary = d.get("value", "")
                break
        sev = LOW
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                s = (metrics[key][0].get("cvssData", {}).get("baseSeverity")
                     or metrics[key][0].get("baseSeverity") or "").lower()
                if s in _SEV_RANK:
                    sev = s
                break
        out.append(CVE(id=cid, severity=sev, summary=summary,
                       url=f"https://nvd.nist.gov/vuln/detail/{cid}"))
    return out


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def run_expose(url: str, *, timeout: int = 10,
               cve_lookup: Callable[[str, str], list[CVE]] | None = None,
               advisor: Callable[["ExposureReport"], str] | None = None,
               on_progress: Callable[[str], None] | None = None) -> ExposureReport:
    """Run the full exposure scan. ``cve_lookup`` and ``advisor`` are injected so
    the pure path stays testable and the scan degrades gracefully when offline."""
    def tick(msg):
        if on_progress:
            on_progress(msg)

    if "://" not in url:
        url = "http://" + url
    report = ExposureReport(url=url)

    tick(f"Fetching {url} …")
    try:
        status, headers, multi, body, final = fetch(url, timeout=timeout)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        report.error = f"Could not fetch {url}: {exc}"
        return report
    report.status = status
    report.final_url = final
    report.products = fingerprint(headers, body)

    # judge scheme/host from the FINAL url — a bare domain may have redirected
    # http -> https, which changes whether HSTS and TLS checks apply.
    final_parsed = urlparse(final)
    is_https = final_parsed.scheme == "https"

    tick("Checking security headers …")
    report.findings += check_security_headers(headers, is_https)
    report.findings += check_cookies(multi, is_https)
    report.findings += check_disclosure(headers, body)

    if is_https and final_parsed.hostname:
        tick("Inspecting TLS …")
        proto, not_after, verify_failed = probe_tls(
            final_parsed.hostname, final_parsed.port or 443, timeout=timeout)
        report.findings += evaluate_tls(proto, not_after, verify_failed)

    if cve_lookup and report.products:
        for name, ver in report.products:
            tick(f"Looking up CVEs for {name} {ver} …")
            cves = cve_lookup(name, ver)
            report.cves += cves
            for c in cves:
                report.findings.append(Finding(
                    "cve", c.severity, f"{c.id} — candidate for {name} {ver}",
                    (c.summary[:200] + "…") if len(c.summary) > 200 else c.summary,
                    f"Verify against your exact build, then patch. {c.url}"))

    if advisor:
        tick("Writing remediation plan …")
        try:
            report.advice = advisor(report)
        except Exception:
            report.advice = ""
    return report


# --------------------------------------------------------------------------
# LLM advisor + reporting
# --------------------------------------------------------------------------

ADVISOR_SYSTEM = (
    "You are a defensive security advisor. You are given the findings of an "
    "external blackbox scan of a website the operator owns. Write a short, "
    "prioritised remediation plan in plain language a junior admin can follow. "
    "Order by real-world risk. Be concrete. Do NOT invent CVEs or findings that "
    "are not in the input. If a finding is only informational, say so."
)


def build_advisor(client, model: str | None = None):
    """Return an ``advisor(report)`` callable backed by a local Ollama model."""
    def advise(report: ExposureReport) -> str:
        lines = [f"Target: {report.final_url or report.url} (HTTP {report.status})"]
        if report.products:
            lines.append("Detected: " + ", ".join(f"{n} {v}" for n, v in report.products))
        for f in report.sorted_findings:
            lines.append(f"- [{f.severity}] {f.title}: {f.detail}")
        prompt = "Scan findings:\n" + "\n".join(lines) + "\n\nWrite the plan."
        return client.generate(prompt, system=ADVISOR_SYSTEM,
                               model=model or client.model, temperature=0.2)
    return advise


def to_markdown(report: ExposureReport) -> str:
    out = [f"# Exposure report — {report.url}", ""]
    if report.error:
        out += [f"**Scan failed:** {report.error}", ""]
        return "\n".join(out)
    out += [f"- **Final URL:** {report.final_url}",
            f"- **HTTP status:** {report.status}",
            f"- **Hygiene grade:** {report.grade}",
            f"- **Detected software:** "
            + (", ".join(f"`{n} {v}`" for n, v in report.products) or "none disclosed"),
            ""]
    out += ["## Findings", ""]
    if not report.findings:
        out.append("No issues found by the checks run. (Absence of evidence is not "
                   "evidence of absence — this is blackbox recon only.)")
    else:
        out += ["| Severity | Category | Finding | Fix |", "|---|---|---|---|"]
        for f in report.sorted_findings:
            out.append(f"| {f.severity} | {f.category} | {f.title} | {f.recommendation} |")
    if report.advice:
        out += ["", "## Remediation plan (AI advisor)", "", report.advice]
    out += ["", "---", "*Blackbox external scan — authorized use only.*"]
    return "\n".join(out)


def print_report(report: ExposureReport, console) -> None:
    if report.error:
        console.print(f"[err]{report.error}[/err]")
        return
    console.print(f"[accent]Exposure: {report.final_url or report.url}[/accent]  "
                  f"(HTTP {report.status}) — hygiene grade [bold]{report.grade}[/bold]")
    if report.products:
        console.print("[muted]Detected:[/muted] "
                      + ", ".join(f"{n} {v}" for n, v in report.products))
    _style = {CRITICAL: "err", HIGH: "err", MEDIUM: "warn", LOW: "info", INFO: "muted"}
    for f in report.sorted_findings:
        console.print(f"  [{_style.get(f.severity, 'muted')}]{f.severity.upper():>8}[/] "
                      f"{f.title}")
    if report.advice:
        console.print("\n[accent]Remediation plan:[/accent]\n" + report.advice)
