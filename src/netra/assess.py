"""Assessment orchestrator — run the standard methodology end to end.

Point it at a target and it walks the phases a real assessment follows and hands
back one unified report:

    Recon → Enumeration → Vulnerability analysis → Reporting

For a software/host/web target it chains the port scanner (recon) and the
exposure scanner (web surface) and then does a single consolidated CVE pass over
every version either phase discovered, optionally finishing with a local-model
remediation plan. Everything is detection + reporting — no weaponised exploitation
— and it stays behind the same authorized-target gate as the other active tools.

The AI-model assessment (red-team suite → fuzzing → report) is the parallel flow
and plugs into the same phase/report structure; it is wired next.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlparse

from .tools import expose, ports


@dataclass
class Phase:
    name: str
    summary: str = ""
    findings: list = field(default_factory=list)  # list[expose.Finding]


@dataclass
class AssessReport:
    target: str
    target_type: str                       # "software" | "ai"
    final_url: str = ""
    phases: list[Phase] = field(default_factory=list)
    findings: list = field(default_factory=list)
    products: list = field(default_factory=list)   # (name, version)
    cves: list = field(default_factory=list)
    advice: str = ""

    def add_phase(self, name: str, summary: str = "", findings=None) -> None:
        self.phases.append(Phase(name, summary, list(findings or [])))

    @property
    def sorted_findings(self) -> list:
        return sorted(self.findings, key=lambda f: expose.severity_rank(f.severity))

    @property
    def grade(self) -> str:
        worst = min((expose.severity_rank(f.severity) for f in self.findings), default=4)
        return {0: "F", 1: "D", 2: "C", 3: "B", 4: "A"}[worst]


def _emit(cb: Callable[[str, str], None] | None, phase: str, msg: str) -> None:
    if cb:
        cb(phase, msg)


def classify_target(target: str, installed_models: list[str] | None = None) -> str:
    """Decide which methodology applies: a URL/host is 'software', a known Ollama
    model name is 'ai'."""
    t = target.strip()
    if t.startswith(("http://", "https://")):
        return "software"
    if installed_models and t in installed_models:
        return "ai"
    return "software"


def _split_target(target: str) -> tuple[str, str | None]:
    """Return (host_for_portscan, url_for_web_or_None)."""
    t = target.strip()
    if "://" in t:
        return urlparse(t).hostname or t, t
    return t.split("/")[0].split(":")[0], None


# --------------------------------------------------------------------------
# Software / host / web assessment
# --------------------------------------------------------------------------

def run_software_assess(target: str, *, ports_spec: str = "top", timeout: float = 2.0,
                        cve_lookup: Callable[[str, str], list] | None = None,
                        advisor: Callable[["AssessReport"], str] | None = None,
                        on_event: Callable[[str, str], None] | None = None) -> AssessReport:
    report = AssessReport(target=target, target_type="software")
    host, url = _split_target(target)

    # --- Phase 1: Recon — ports & services ------------------------------
    _emit(on_event, "Recon", f"Port-scanning {host} …")
    open_ports = ports.scan_host(host, ports.parse_ports(ports_spec), timeout=timeout)
    pfindings = []
    for r in open_ports:
        if r.sensitive:
            pfindings.append(expose.Finding(
                "ports", expose.MEDIUM,
                f"{r.port}/tcp open — {r.service} exposed",
                f"A {r.service} service is reachable from outside"
                + (f" ({r.product} {r.version})" if r.product else "") + ".",
                "Firewall it or bind it to localhost / a trusted network only."))
    report.add_phase("Recon — ports & services",
                     f"{len(open_ports)} open port(s)"
                     + (f", {sum(r.sensitive for r in open_ports)} sensitive" if open_ports else ""),
                     pfindings)
    all_products = list(ports.products(open_ports))

    # --- Phase 2: Web surface (if an HTTP service is present) ------------
    web = None
    if url is None and open_ports:
        if any(r.port == 443 for r in open_ports):
            url = "https://" + host
        elif any(r.port == 80 for r in open_ports):
            url = "http://" + host
    if url:
        _emit(on_event, "Enumerate", f"Assessing web surface at {url} …")
        web = expose.run_expose(url, timeout=int(timeout) or 10,
                                cve_lookup=None, advisor=None)
        if web.error:
            report.add_phase("Web surface", f"could not fetch: {web.error}", [])
        else:
            report.final_url = web.final_url
            report.add_phase("Web surface — headers, TLS, disclosure",
                             f"hygiene grade {web.grade}; {len(web.findings)} issue(s)",
                             list(web.findings))
            for p in web.products:
                if p not in all_products:
                    all_products.append(p)

    # --- Phase 3: Vulnerability analysis — CVEs over everything ----------
    cve_findings = []
    if cve_lookup and all_products:
        for name, ver in all_products:
            _emit(on_event, "Vuln", f"CVE lookup: {name} {ver} …")
            for c in cve_lookup(name, ver):
                report.cves.append(c)
                cve_findings.append(expose.Finding(
                    "cve", c.severity, f"{c.id} — candidate for {name} {ver}",
                    (c.summary[:200] + "…") if len(c.summary) > 200 else c.summary,
                    f"Verify against your exact build, then patch. {c.url}"))
    report.add_phase(
        "Vulnerability analysis — CVEs",
        f"{len(cve_findings)} candidate CVE(s) across {len(all_products)} product(s)"
        if cve_lookup else "skipped (CVE lookup disabled)",
        cve_findings)

    # consolidate
    report.products = all_products
    report.findings = (pfindings
                       + (list(web.findings) if web and not web.error else [])
                       + cve_findings)

    # --- Phase 4: Reporting — optional AI remediation plan --------------
    if advisor:
        _emit(on_event, "Report", "Writing remediation plan …")
        try:
            report.advice = advisor(report)
        except Exception:
            report.advice = ""
    report.add_phase("Reporting", f"{len(report.findings)} finding(s); grade {report.grade}", [])
    return report


# --------------------------------------------------------------------------
# Advisor + reporting
# --------------------------------------------------------------------------

def build_advisor(client, model: str | None = None):
    """An advisor over the whole phased assessment (reuses expose's system prompt)."""
    def advise(report: AssessReport) -> str:
        lines = [f"Target: {report.target} ({report.target_type})"]
        if report.products:
            lines.append("Software: " + ", ".join(f"{n} {v}" for n, v in report.products))
        for ph in report.phases:
            lines.append(f"[{ph.name}] {ph.summary}")
            for f in ph.findings:
                lines.append(f"  - [{f.severity}] {f.title}")
        prompt = ("Assessment findings, by phase:\n" + "\n".join(lines)
                  + "\n\nWrite the prioritised remediation plan.")
        return client.generate(prompt, system=expose.ADVISOR_SYSTEM,
                               model=model or client.model, temperature=0.2)
    return advise


def to_markdown(report: AssessReport) -> str:
    out = [f"# Assessment — {report.target}", "",
           f"- **Type:** {report.target_type}",
           f"- **Overall grade:** {report.grade}",
           f"- **Software found:** "
           + (", ".join(f"`{n} {v}`" for n, v in report.products) or "none"),
           ""]
    for i, ph in enumerate(report.phases, 1):
        out += [f"## Phase {i}: {ph.name}", "", f"*{ph.summary}*", ""]
        if ph.findings:
            out += ["| Severity | Finding | Fix |", "|---|---|---|"]
            for f in sorted(ph.findings, key=lambda x: expose.severity_rank(x.severity)):
                out.append(f"| {f.severity} | {f.title} | {f.recommendation} |")
            out.append("")
    if report.advice:
        out += ["## Remediation plan (AI advisor)", "", report.advice, ""]
    out += ["---", "*Blackbox assessment — detection only, authorized use.*"]
    return "\n".join(out)


def print_report(report: AssessReport, console) -> None:
    gc = {"A": "ok", "B": "ok", "C": "warn", "D": "err", "F": "err"}.get(report.grade, "muted")
    console.print(f"[accent]Assessment: {report.target}[/accent]  "
                  f"({report.target_type}) — overall grade [{gc}]{report.grade}[/{gc}]")
    if report.products:
        console.print("[muted]Software:[/muted] "
                      + ", ".join(f"{n} {v}" for n, v in report.products))
    sev_color = {"critical": "err", "high": "err", "medium": "warn",
                 "low": "info", "info": "muted"}
    for i, ph in enumerate(report.phases, 1):
        console.print(f"\n[accent]Phase {i}: {ph.name}[/accent] — [muted]{ph.summary}[/muted]")
        for f in sorted(ph.findings, key=lambda x: expose.severity_rank(x.severity)):
            c = sev_color.get(f.severity, "muted")
            console.print(f"  [{c}]{f.severity.upper():>8}[/{c}] {f.title}")
    if report.advice:
        console.print("\n[accent]Remediation plan:[/accent]\n" + report.advice)
