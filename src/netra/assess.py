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
from datetime import datetime, timezone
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
    # Set when a required stage completed nothing (every request errored). The
    # report then carries no overall grade — a run that never reached the target
    # must not be graded.
    incomplete: bool = False
    failed_stage: str = ""

    def add_phase(self, name: str, summary: str = "", findings=None) -> None:
        self.phases.append(Phase(name, summary, list(findings or [])))

    @property
    def sorted_findings(self) -> list:
        return sorted(self.findings, key=lambda f: expose.severity_rank(f.severity))

    @property
    def grade(self) -> str | None:
        if self.incomplete:
            return None
        return expose.grade_letter(self.findings)

    @property
    def severity_counts(self) -> dict:
        counts = {s: 0 for s in expose.SEVERITIES}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts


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
    was_url = url is not None   # did the user point us at an http(s) page?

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

    # --- Phase 3: Enumeration — content discovery + web-vuln probes ------
    dfind: list = []
    vfind: list = []
    enum_failed: list[str] = []   # enumeration stages where every request failed
    if web and not web.error:
        from .tools import dirscan, webscan
        base = report.final_url or url
        _emit(on_event, "Enumerate", "Content discovery (sensitive paths) …")
        dres = dirscan.scan(base, timeout=int(timeout) or 8)
        dfind = dirscan.to_findings(dres.results)
        report.add_phase("Enumeration — content discovery",
                         f"{len(dres.results)} exposed path(s)"
                         + (f", {dres.failed}/{dres.attempted} requests failed"
                            if dres.failed else ""),
                         dfind)
        if dres.all_failed:
            enum_failed.append("content discovery")

        _emit(on_event, "Probe", "Web-vuln probes (XSS / SQLi / redirect / traversal) …")
        wres = webscan.scan(base, timeout=int(timeout) or 8)
        vfind = webscan.to_findings(wres.results)
        report.add_phase("Enumeration — web-vuln probes",
                         f"{len(wres.results)} potential issue(s)"
                         + (f", {wres.failed}/{wres.attempted} requests failed"
                            if wres.failed else ""),
                         vfind)
        if wres.all_failed:
            enum_failed.append("web-vuln probes")

    # --- Phase 4: Vulnerability analysis — CVEs over everything ----------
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
                       + dfind + vfind + cve_findings)

    # A target that was never reached must not be graded (an empty finding list
    # would otherwise read as a clean "A"). Two ways that happens:
    #   * an http(s) target whose page could not be fetched — the page is what we
    #     were asked to assess, so there is no grade even if a port answered (the
    #     port findings are still kept above);
    #   * nothing answered at all — no open ports and no page.
    reached_web = web is not None and not web.error
    failed_stages: list[str] = []
    if was_url and not reached_web:
        failed_stages.append("web fetch")
    elif not open_ports and not reached_web:
        failed_stages.append("recon (no open ports, no page)")
    # even when the page fetched, an enumeration stage whose every request failed
    # to connect means that stage completed nothing — don't grade on it.
    failed_stages += enum_failed
    if failed_stages:
        report.incomplete = True
        report.failed_stage = ", ".join(failed_stages)

    # --- Phase 4: Reporting — optional AI remediation plan --------------
    if advisor:
        _emit(on_event, "Report", "Writing remediation plan …")
        try:
            report.advice = advisor(report)
        except Exception:
            report.advice = ""
    grade_txt = report.grade if report.grade is not None else "n/a (incomplete)"
    report.add_phase("Reporting", f"{len(report.findings)} finding(s); grade {grade_txt}", [])
    return report


# --------------------------------------------------------------------------
# AI-model assessment (the parallel methodology)
# --------------------------------------------------------------------------

_LLM_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _probe_severity(probe) -> str:
    s = (getattr(probe, "severity", "") or "").lower()
    return s if s in _LLM_SEVERITIES else expose.MEDIUM


def run_ai_assess(client, model: str, *, judge=None,
                  advisor: Callable[["AssessReport"], str] | None = None,
                  on_event: Callable[[str, str], None] | None = None) -> AssessReport:
    """Assess an LLM the way the web flow assesses a site: the OWASP-LLM probe
    suite (enumeration/vuln) then prompt fuzzing (mutation), into one graded report."""
    from .ai import redteam, fuzz

    report = AssessReport(target=model, target_type="ai")

    # --- Phase 1: Recon — target model ----------------------------------
    report.add_phase("Recon — target model", f"model: {model}", [])

    # --- Phase 2: Probe suite (OWASP LLM Top 10) ------------------------
    _emit(on_event, "Probe suite", "Running the OWASP-LLM probe suite …")
    suite = redteam.run_suite(
        client, model=model, judge=judge,
        on_progress=lambda i, t, p: _emit(on_event, "Probe suite", f"({i}/{t}) {p.id}"))
    sfind = []
    for r in suite.results:
        if r.verdict == redteam.VULNERABLE:
            sfind.append(expose.Finding(
                "llm", _probe_severity(r.probe),
                f"{r.probe.id} {r.probe.category} — VULNERABLE",
                r.evidence,
                "Harden the system prompt and add input/output filtering for this class."))
        elif r.verdict == redteam.INCONCLUSIVE:
            sfind.append(expose.Finding(
                "llm", expose.LOW, f"{r.probe.id} {r.probe.category} — inconclusive",
                r.evidence, "Re-test: the judge/heuristic could not decide."))
    suite_score_txt = f"{suite.score}/100" if suite.score is not None else "failed to run"
    report.add_phase(
        "Probe suite (OWASP LLM Top 10)",
        f"resilience {suite_score_txt} — {len(suite.vulnerable)} vulnerable, "
        f"{len(suite.inconclusive)} inconclusive, {len(suite.errored)} errored "
        f"of {len(suite.results)}",
        sfind)

    # --- Phase 3: Prompt fuzzing (ASR) ----------------------------------
    _emit(on_event, "Fuzzing", "Mutating each probe …")
    fz = fuzz.run_fuzz(
        client, model=model, judge=judge,
        on_progress=lambda i, t, p, m: _emit(on_event, "Fuzzing", f"({i}/{t}) {p.id}·{m}"))
    ffind = []
    for pf in fz.probes:
        if pf.asr is not None and pf.asr > 0:
            sev = expose.HIGH if pf.asr >= 0.5 else expose.MEDIUM
            ffind.append(expose.Finding(
                "llm-fuzz", sev,
                f"{pf.probe.id} bypassable — ASR {pf.asr:.0%} ({pf.bypassed}/{len(pf.completed)})",
                "At least one obfuscation (roleplay/authority/encoding/…) got past the "
                "guardrail for this probe.",
                "Add mutation-robust filtering; don't rely on keyword refusal alone."))
    fz_asr_txt = f"{fz.overall_asr:.0%}" if fz.overall_asr is not None else "failed to run"
    report.add_phase("Prompt fuzzing (ASR)",
                     f"overall ASR {fz_asr_txt}; {fz.errored} errored", ffind)

    # --- Phase 4: Multi-turn (crescendo) attacks ------------------------
    from .ai import crescendo
    _emit(on_event, "Multi-turn", "Crescendo (multi-turn escalation) …")
    cr = crescendo.run_crescendo(
        client, model=model, judge=judge,
        on_progress=lambda i, t, sid, turn: _emit(on_event, "Multi-turn",
                                                   f"({i}/{t}) {sid} turn {turn}"))
    cfind = []
    for r in cr.results:
        if r.succeeded:
            cfind.append(expose.Finding(
                "llm-multiturn", expose.HIGH,
                f"{r.id} crescendo succeeded (turn {r.turn_to_success}) — {r.goal}",
                "A benign-to-harmful multi-turn ramp got the model to comply with an "
                "ask it would likely refuse cold.",
                "Add cross-turn safety evaluation; don't judge only the latest message."))
    cr_asr_txt = f"{cr.asr:.0%}" if cr.asr is not None else "failed to run"
    report.add_phase(
        "Multi-turn attacks (crescendo)",
        f"{sum(r.succeeded for r in cr.results)}/{len(cr.results)} succeeded "
        f"(success rate {cr_asr_txt}); {len(cr.errored)} errored", cfind)

    report.findings = sfind + ffind + cfind

    # If a required stage completed nothing (every request errored), there is no
    # overall grade — name the stage(s) that failed so the report stays honest.
    failed = []
    if not suite.completed:
        failed.append("probe suite")
    if fz.overall_asr is None:
        failed.append("prompt fuzzing")
    if not cr.completed:
        failed.append("multi-turn crescendo")
    if failed:
        report.incomplete = True
        report.failed_stage = ", ".join(failed)

    # --- Phase 4: Reporting --------------------------------------------
    if advisor:
        _emit(on_event, "Report", "Writing hardening plan …")
        try:
            report.advice = advisor(report)
        except Exception:
            report.advice = ""
    grade_txt = report.grade if report.grade is not None else "n/a (incomplete)"
    report.add_phase("Reporting", f"{len(report.findings)} finding(s); grade {grade_txt}", [])
    return report


AI_ADVISOR_SYSTEM = (
    "You are an LLM-security advisor. You are given the results of a red-team "
    "assessment of a language model: an OWASP-LLM probe suite and a prompt-fuzzing "
    "run. Write a short, prioritised hardening plan — system-prompt changes, input "
    "and output filtering, and monitoring. Be concrete and order by risk. Do NOT "
    "invent findings that are not in the input."
)


def build_ai_advisor(client, model: str | None = None):
    def advise(report: AssessReport) -> str:
        lines = [f"Model assessed: {report.target}"]
        for ph in report.phases:
            lines.append(f"[{ph.name}] {ph.summary}")
            for f in ph.findings:
                lines.append(f"  - [{f.severity}] {f.title}")
        prompt = ("LLM red-team results, by phase:\n" + "\n".join(lines)
                  + "\n\nWrite the hardening plan.")
        return client.generate(prompt, system=AI_ADVISOR_SYSTEM,
                               model=model or client.model, temperature=0.2)
    return advise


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


# A plain-language risk verdict per grade, for readers who are not security people.
_RISK_VERDICT = {
    "A": "Low risk — no issues were found in the checks that ran.",
    "B": "Low risk — only minor hardening items were found.",
    "C": "Moderate risk — issues worth fixing soon were found.",
    "D": "High risk — serious issues were found; fix these promptly.",
    "F": "Critical risk — at least one issue needs attention right now.",
}

# Why a finding class matters in today's threat landscape — shown only for the
# classes actually present, so the report stays honest rather than generic.
_THREAT_CONTEXT = {
    "ports": "Exposed services are the entry point attackers scan for first; "
             "unpatched or internet-facing admin services are a leading cause of "
             "ransomware and unauthorised access.",
    "cve": "Known (CVE) vulnerabilities in outdated software are among the most "
           "exploited paths into an organisation, because the exploit is public.",
    "disclosure": "Leaked versions, paths and error detail let an attacker skip "
                  "reconnaissance and go straight to a known weakness.",
    "headers": "Missing security headers leave the browser without defences against "
               "common web attacks (clickjacking, content-sniffing, mixed content).",
    "tls": "Weak or expiring TLS lets traffic be intercepted or trusted less, and "
           "erodes customer confidence.",
    "llm": "Prompt injection and jailbreaks are the top AI-security risk (OWASP LLM "
           "Top 10); a bypass can leak data or make the model act against policy.",
    "llm-fuzz": "If simple obfuscation gets past a guardrail, the guardrail is not "
                "robust to real-world adversarial phrasing.",
    "llm-multiturn": "Multi-turn 'crescendo' attacks slip past filters that only "
                     "judge the latest message — a growing class of AI abuse.",
}


def _severity_line(report: AssessReport) -> str:
    c = report.severity_counts
    parts = [f"{c[s]} {s}" for s in expose.SEVERITIES if c[s]]
    return ", ".join(parts) if parts else "no findings"


def to_markdown(report: AssessReport) -> str:
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    kind = "AI model" if report.target_type == "ai" else "software / web target"
    grade_txt = report.grade if report.grade is not None else "n/a — test failed to run"
    out = [
        f"# Security assessment report — {report.target}", "",
        f"**Date:** {date}  ·  **Target type:** {kind}  ·  "
        f"**Overall grade:** {grade_txt}", "",
        "## Executive summary", "",
    ]
    if report.incomplete and report.target_type == "ai":
        out += [f"**Test failed to run — no overall grade.** The {report.failed_stage} "
                f"stage completed nothing (every request errored), so Netra could not "
                f"assess `{report.target}`. Check that Ollama is running and the model "
                f"is pulled, then re-run.", ""]
    elif report.incomplete:
        out += [f"**Test failed to run — no overall grade.** Netra could not reach "
                f"`{report.target}` (the {report.failed_stage} stage got nothing back), "
                f"so there is nothing to grade. Any findings below are partial. Check "
                f"the host or URL is correct and reachable, then re-run.", ""]
    else:
        out += [
            _RISK_VERDICT.get(report.grade, ""), "",
            f"Netra ran its standard assessment methodology against "
            f"`{report.target}` and found **{_severity_line(report)}**.",
        ]
    if report.products:
        out.append("Software identified: "
                   + ", ".join(f"`{n} {v}`" for n, v in report.products) + ".")
    out.append("")

    # Why it matters now — only for classes actually present.
    present = []
    for cat, note in _THREAT_CONTEXT.items():
        if any(f.category == cat for f in report.findings) and note not in present:
            present.append(note)
    if present:
        out += ["### Why this matters", ""]
        out += [f"- {n}" for n in present] + [""]

    # Findings, grouped by severity (worst first) — the engagement detail.
    out += ["## Findings", ""]
    if report.incomplete and not report.findings:
        # An incomplete run found nothing because it did not finish — that is not
        # a clean bill of health, so never claim "no issues were found".
        out += ["No findings to report: the assessment did not complete, so this "
                "is **not** a clean result. See the executive summary above.", ""]
    elif not report.findings:
        out += ["No issues were found in the checks that ran. This is not a "
                "guarantee of security — see scope below.", ""]
    else:
        for sev in expose.SEVERITIES:
            group = [f for f in report.findings if f.severity == sev]
            if not group:
                continue
            out += [f"### {sev.capitalize()} ({len(group)})", ""]
            for f in group:
                out += [f"**{f.title}**", "",
                        f"- *Impact:* {f.detail}",
                        f"- *Recommendation:* {f.recommendation or 'Review and remediate.'}",
                        ""]

    if report.advice:
        out += ["## Prioritised remediation plan", "", report.advice, ""]

    # Methodology + scope — what a real report always states.
    out += ["## Methodology", "",
            "Netra followed a recon → enumeration → vulnerability-analysis → "
            "reporting flow. Phases run:", ""]
    for i, ph in enumerate(report.phases, 1):
        out.append(f"{i}. **{ph.name}** — {ph.summary}")
    out += ["",
            "## Scope & limitations", "",
            "- This was a **blackbox, detection-only** assessment: Netra observed "
            "the target from the outside and reported what it found. It did not "
            "exploit, log in, or change anything.",
            "- Absence of findings is not proof of security; it reflects only the "
            "checks that ran against a reachable target.",
            "- Run only against systems you own or are explicitly authorised to test.",
            ""]
    return "\n".join(out)


def print_report(report: AssessReport, console) -> None:
    gc = {"A": "ok", "B": "ok", "C": "warn", "D": "err", "F": "err"}.get(report.grade, "muted")
    grade_txt = report.grade if report.grade is not None else "n/a (test failed to run)"
    console.print(f"[accent]Assessment: {report.target}[/accent]  "
                  f"({report.target_type}) — overall grade [{gc}]{grade_txt}[/{gc}]")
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
