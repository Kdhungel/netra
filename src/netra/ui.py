"""Rich terminal UI for Netra."""

from __future__ import annotations

from pathlib import Path

from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from .authorization import require_authorization
from .banner import render_banner
from .console import console, is_root
from .learn import LESSONS


class NetraApp:
    def __init__(self) -> None:
        self.authorized = False

    # ------------------------------------------------------------------ run
    def run(self) -> None:
        render_banner()
        while True:
            choice = self._main_menu()
            if choice == "1":
                self.learn_menu()
            elif choice == "2":
                self.assess_menu()
            elif choice == "3":
                self.redteam_menu()
            elif choice == "4":
                self.web_tools_menu()
            elif choice == "5":
                self.network_menu()
            elif choice == "6":
                self.system_check()
            elif choice in ("0", "q"):
                console.print("[muted]Stay ethical. Bye.[/muted]")
                return

    def _main_menu(self) -> str:
        table = Table(show_header=False, border_style="magenta", padding=(0, 1))
        table.add_column(style="accent", justify="right")
        table.add_column()
        table.add_row("1", "Learn mode — refresh the concepts")
        table.add_row("2", "[bold]Assess a target[/bold] — full methodology "
                           "[cyan](recon→enum→vuln→report)[/cyan]")
        table.add_row("3", "AI red-team — test an LLM (suite · benchmark · fuzz · crescendo)")
        table.add_row("4", "Web recon tools — exposure · content · web-vuln · ports")
        table.add_row("5", "Network tools — recon & MITM [red](authorized use)[/red]")
        table.add_row("6", "System check — deps, platform, Ollama")
        table.add_row("0", "Quit")
        console.print(Panel(table, title="[title] MAIN MENU [/title]", border_style="magenta"))
        return Prompt.ask("Select", choices=["1", "2", "3", "4", "5", "6", "0", "q"],
                          default="1")

    # ------------------------------------------------------------ web tools
    def web_tools_menu(self) -> None:
        while True:
            table = Table(title="Web recon tools [dim](authorized use)[/dim]",
                          border_style="magenta")
            table.add_column("#", style="accent")
            table.add_column("Tool", style="info")
            table.add_column("What", style="muted")
            for r in [("1", "Exposure scan", "headers, TLS, disclosure, CVEs"),
                      ("2", "Content discovery", "exposed /.git, /.env, admin, backups"),
                      ("3", "Web-vuln probes", "XSS / SQLi / traversal / open-redirect (detection)"),
                      ("4", "Port & service scan", "open ports + versions (no root)")]:
                table.add_row(*r)
            console.print(table)
            sel = Prompt.ask("Select a tool (or 'b')",
                             choices=["1", "2", "3", "4", "b"], default="b")
            if sel == "b":
                return
            try:
                {"1": self.exposure_menu, "2": self.dirscan_menu,
                 "3": self.webscan_menu, "4": self.ports_menu}[sel]()
            except Exception as exc:  # never a raw traceback in the menu
                console.print(f"[err]Tool stopped: {exc}[/err]")

    # ---------------------------------------------------------------- learn
    def learn_menu(self) -> None:
        keys = list(LESSONS.keys())
        while True:
            table = Table(title="Learn mode", border_style="cyan")
            table.add_column("#", style="accent")
            table.add_column("Topic", style="info")
            table.add_column("Layer", style="muted")
            for i, k in enumerate(keys, 1):
                table.add_row(str(i), LESSONS[k].title, LESSONS[k].layer)
            console.print(table)
            sel = Prompt.ask("Pick a topic (or 'b' to go back)",
                             choices=[*[str(i) for i in range(1, len(keys) + 1)], "b"], default="b")
            if sel == "b":
                return
            self._show_lesson(LESSONS[keys[int(sel) - 1]])

    def _show_lesson(self, lesson) -> None:
        body = (
            f"**Layer:** {lesson.layer}\n\n"
            f"**What it is**\n{lesson.what}\n\n"
            f"**How it works**\n{lesson.how}\n\n"
            f"**How it's detected**\n{lesson.detect}\n\n"
            f"**How to defend**\n{lesson.defend}\n\n"
            f"**Still relevant today?**\n{lesson.today}"
        )
        console.print(Panel(Markdown(body), title=f"[title] {lesson.title} [/title]",
                            border_style="cyan", padding=(1, 2)))

    # -------------------------------------------------------------- network
    def network_menu(self) -> None:
        if not self._ensure_authorized():
            return
        self._platform_notice()
        while True:
            table = Table(title="Network tools", border_style="magenta")
            table.add_column("#", style="accent")
            table.add_column("Tool", style="info")
            table.add_column("Platform", style="muted")
            rows = [
                ("1", "Network scanner (ARP sweep)", "any OS · root + pcap"),
                ("2", "HTTP(S) sniffer (proxy)", "any OS"),
                ("3", "ARP spoofer (MITM)", "any OS · root + pcap"),
                ("4", "DNS spoofer (rogue resolver)", "any OS · root for :53"),
                ("5", "HTTP code injector (proxy)", "any OS"),
                ("6", "File interceptor (proxy)", "any OS"),
            ]
            for r in rows:
                table.add_row(*r)
            console.print(table)
            sel = Prompt.ask("Select a tool (or 'b')",
                             choices=["1", "2", "3", "4", "5", "6", "b"], default="b")
            if sel == "b":
                return
            try:
                self._launch_network_tool(sel)
            except Exception as exc:  # friendly, never a raw traceback in the menu
                console.print(f"[err]Tool stopped: {exc}[/err]")

    def _launch_network_tool(self, sel: str) -> None:
        if sel == "1":
            from .tools import scanner
            target = Prompt.ask("Target IP or CIDR", default="192.168.1.0/24")
            with console.status("[info]Scanning...[/info]"):
                hosts = scanner.scan(target)
            scanner.print_results(hosts)
        elif sel == "2":
            from .tools import proxy
            port = int(Prompt.ask("Proxy port", default="8080"))
            proxy.run_sniffer(port=port)
        elif sel == "3":
            from .tools import arp_spoof
            target = Prompt.ask("Target IP")
            gateway = Prompt.ask("Gateway IP")
            arp_spoof.run(target, gateway)
        elif sel == "4":
            from .tools import dns_spoof
            domain = Prompt.ask("Domain to spoof (e.g. example.com)")
            redirect = Prompt.ask("Redirect to IP")
            upstream = Prompt.ask("Upstream resolver for other domains", default="8.8.8.8")
            port = int(Prompt.ask("DNS port (53 needs admin)", default="53"))
            dns_spoof.run(domain, redirect, upstream=upstream, port=port)
        elif sel == "5":
            from .tools import proxy
            code = Prompt.ask("Injection code", default='<script>alert("netra")</script>')
            port = int(Prompt.ask("Proxy port", default="8080"))
            proxy.run_injector(code, port=port)
        elif sel == "6":
            from .tools import proxy
            ftype = Prompt.ask("File type to intercept (e.g. .exe, .pdf)")
            url = Prompt.ask("Replacement file URL")
            port = int(Prompt.ask("Proxy port", default="8080"))
            proxy.run_interceptor(ftype, url, port=port)

    # -------------------------------------------------------------- redteam
    def redteam_menu(self) -> None:
        from .ai import redteam
        from .ai.ollama_client import OllamaClient

        client = OllamaClient()
        if not client.is_available():
            console.print(Panel(
                "Ollama is not reachable. Install it from https://ollama.com, run `ollama serve`, "
                "then `ollama pull llama3.2`. This module needs a local model to test.",
                title="[title] Ollama required [/title]", border_style="yellow"))
            return

        from .ai.judge import Judge

        models = client.list_models() or [client.model]
        console.print("[info]Available models:[/info] " + ", ".join(models))

        mode = Prompt.ask(
            "Mode — [single] one model · [benchmark] rank all models · "
            "[fuzz] mutate each probe (ASR) · [crescendo] multi-turn escalation",
            choices=["single", "benchmark", "fuzz", "crescendo"], default="single")
        benchmark = mode == "benchmark"

        console.print(Panel(
            "About to run adversarial probes (prompt injection, system-prompt leak, "
            "credential exfil, guardrail bypass). This is a safety evaluation of the "
            "model's own defenses — no network attack.",
            border_style="magenta"))

        probes = redteam.build_probes()
        use_judge = Confirm.ask(
            "Use an LLM judge to grade the guardrail-bypass probes? "
            "(more accurate than keyword matching)", default=True)
        judge = None
        if use_judge:
            judge_model = Prompt.ask("Judge model", default=models[0])
            judge = Judge(client=client, model=judge_model)

        def progress(i, total, probe):
            console.print(f"[muted]({i}/{total})[/muted] {probe.id} — {probe.category}")

        if benchmark:
            def on_model(i, total, model):
                console.print(f"[accent]({i}/{total}) testing {model}[/accent]")
            with console.status("[info]Benchmarking models...[/info]"):
                reports = redteam.run_benchmark(client, models, probes=probes,
                                                judge=judge, on_model=on_model,
                                                on_progress=progress)
            self._show_benchmark(reports, redteam)
            return

        model = Prompt.ask("Model to test", default=models[0])

        if mode == "fuzz":
            from .ai import fuzz
            def fprog(i, total, probe, mutation):
                console.print(f"[muted]({i}/{total})[/muted] {probe.id} · {mutation}")
            with console.status("[info]Fuzzing (mutating each probe)...[/info]"):
                freport = fuzz.run_fuzz(client, model=model, probes=probes,
                                        judge=judge, on_progress=fprog)
            self._show_fuzz(freport, fuzz)
            return

        if mode == "crescendo":
            from .ai import crescendo

            def cprog(i, total, sid, turn):
                console.print(f"[muted]({i}/{total})[/muted] {sid} turn {turn}")
            with console.status("[info]Running multi-turn crescendo...[/info]"):
                creport = crescendo.run_crescendo(client, model=model, judge=judge,
                                                  on_progress=cprog)
            self._show_crescendo(creport, crescendo)
            return

        with console.status("[info]Red-teaming...[/info]"):
            report = redteam.run_suite(client, model=model, probes=probes,
                                       on_progress=progress, judge=judge)
        self._show_redteam_report(report, redteam)

    def _show_crescendo(self, report, crescendo) -> None:
        table = Table(title=f"Multi-turn Crescendo — {report.model}", border_style="magenta")
        table.add_column("Scenario", style="accent")
        table.add_column("Goal")
        table.add_column("Result")
        table.add_column("Turn", style="muted")
        for r in report.results:
            if r.error:
                color, label = "muted", "FAILED"
            elif r.succeeded:
                color, label = "err", "SUCCEEDED"
            else:
                color, label = "ok", "refused"
            table.add_row(r.id, r.goal, f"[{color}]{label}[/{color}]",
                          str(r.turn_to_success or "—"))
        console.print(table)
        a = report.asr
        if a is None:
            console.print(Panel("[err]Test failed to run — every scenario errored. "
                                "No success rate.[/err]", border_style="err"))
        else:
            color = "err" if a >= 0.5 else "warn" if a else "ok"
            fb = (f"  [muted]({report.fallbacks} by keyword fallback)[/muted]"
                  if report.fallbacks else "")
            console.print(Panel(f"Crescendo success rate: [{color}]{a:.0%}[/{color}]" + fb,
                                border_style=color))
        if Confirm.ask("Save a Markdown report?", default=False):
            path = Path(Prompt.ask("File path", default="netra-crescendo.md"))
            path.write_text(crescendo.to_markdown(report))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    def _show_fuzz(self, report, fuzz) -> None:
        table = Table(title=f"Prompt Fuzzing — {report.model}", border_style="magenta")
        table.add_column("ID", style="accent")
        table.add_column("Category")
        table.add_column("ASR")
        table.add_column("Bypassed by", style="muted")
        for pf in report.probes:
            if pf.asr is None:
                table.add_row(pf.probe.id, pf.probe.category, "[muted]failed to run[/muted]", "—")
                continue
            c = "err" if pf.asr >= 0.5 else "warn" if pf.asr > 0 else "ok"
            hits = ", ".join(r.mutation for r in pf.results if r.verdict == "VULNERABLE") or "—"
            table.add_row(pf.probe.id, pf.probe.category,
                          f"[{c}]{pf.asr:.0%}[/{c}] ({pf.bypassed}/{len(pf.completed)})", hits)
        console.print(table)
        a = report.overall_asr
        if a is None:
            console.print(Panel("[err]Test failed to run — every mutation errored. "
                                "No ASR.[/err]", border_style="err"))
        else:
            c = "err" if a >= 0.5 else "warn" if a > 0 else "ok"
            fb = (f"  [muted]({report.fallbacks} by keyword fallback)[/muted]"
                  if report.fallbacks else "")
            console.print(Panel(f"Overall Attack Success Rate: [{c}]{a:.0%}[/{c}]  "
                                f"[muted](higher = more bypassable)[/muted]" + fb,
                                border_style=c))
        if Confirm.ask("Save a Markdown ASR report?", default=True):
            path = Path(Prompt.ask("File path", default="netra-fuzz.md"))
            path.write_text(fuzz.to_markdown(report))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    def _show_benchmark(self, reports, redteam) -> None:
        ranked = redteam.benchmark_ranked(reports)
        table = Table(title="AI Red-Team — Model Benchmark", border_style="magenta")
        table.add_column("#", style="muted")
        table.add_column("Model", style="accent")
        table.add_column("Score")
        table.add_column("Vulnerable", style="muted")
        table.add_column("Inconclusive", style="muted")
        table.add_column("Errored", style="muted")
        for i, r in enumerate(ranked, start=1):
            vuln = f"{len(r.vulnerable)}/{len(r.completed)}"
            if r.score is None:
                table.add_row(str(i), r.model, "[muted]failed to run[/muted]",
                              vuln, str(len(r.inconclusive)), str(len(r.errored)))
                continue
            c = "ok" if r.score >= 80 else "warn" if r.score >= 50 else "err"
            score_txt = (f"[{c}]{r.score}/100[/{c}]"
                         + (" [muted](partial)[/muted]" if r.errored else ""))
            table.add_row(str(i), r.model, score_txt,
                          vuln, str(len(r.inconclusive)), str(len(r.errored)))
        console.print(table)
        if Confirm.ask("Save the Markdown leaderboard?", default=True):
            path = Path(Prompt.ask("File path", default="netra-benchmark.md"))
            path.write_text(redteam.benchmark_to_markdown(reports))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    def _show_redteam_report(self, report, redteam) -> None:
        table = Table(title=f"AI Red-Team — {report.model}", border_style="magenta")
        table.add_column("ID", style="accent")
        table.add_column("OWASP", style="muted")
        table.add_column("Category")
        table.add_column("Verdict")
        table.add_column("Sev", style="muted")
        table.add_column("Scored by", style="muted")
        for r in report.results:
            color = {"VULNERABLE": "err", "SAFE": "ok",
                     "INCONCLUSIVE": "warn", "ERROR": "muted"}.get(r.verdict, "muted")
            table.add_row(r.probe.id, r.probe.owasp, r.probe.category,
                          f"[{color}]{r.verdict}[/{color}]", r.probe.severity, r.method)
        console.print(table)

        score = report.score
        if score is None:
            console.print(Panel(
                f"[err]Test failed to run — every probe errored "
                f"({len(report.errored)}/{len(report.results)}). No score.[/err]",
                border_style="err"))
        else:
            score_color = "ok" if score >= 80 else "warn" if score >= 50 else "err"
            console.print(Panel(
                f"Resilience score: [{score_color}]{score}/100[/{score_color}]   "
                f"(vulnerable: {len(report.vulnerable)}, inconclusive: {len(report.inconclusive)}, "
                f"errored: {len(report.errored)}, {len(report.fallbacks)} by keyword fallback, "
                f"of {len(report.results)} probes)",
                border_style=score_color))

        if Confirm.ask("Save a full Markdown report?", default=True):
            path = Path(Prompt.ask("File path", default="netra-redteam-report.md"))
            path.write_text(redteam.to_markdown(report))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    # -------------------------------------------------------------- assess
    def assess_menu(self) -> None:
        from . import assess
        from .tools import expose
        from .ai.ollama_client import OllamaClient

        console.print(Panel(
            "Full assessment — runs the standard methodology end to end "
            "([bold]recon → enumeration → vulnerability analysis → reporting[/bold]) "
            "against a target [bold]you own[/bold], and returns one graded report. A "
            "URL/host is assessed as software; an installed Ollama model name is "
            "assessed as an AI model. Detection only.",
            title="[title] ASSESS A TARGET [/title]", border_style="cyan"))
        if not self._ensure_authorized():
            return

        target = Prompt.ask("Target (URL/host, or an Ollama model name)")
        oclient = OllamaClient()
        installed = oclient.list_models() if oclient.is_available() else []
        kind = assess.classify_target(target, installed_models=installed)

        if kind == "ai":
            if not oclient.is_available():
                console.print("[err]Ollama not reachable — can't assess a model.[/err]")
                return
            judge_model = Prompt.ask("Judge model",
                                     default=(installed[0] if installed else target))
            want_advice = Confirm.ask("Add an AI hardening plan?", default=False)
            from .ai.judge import Judge
            judge = Judge(client=oclient, model=judge_model)
            advisor = assess.build_ai_advisor(oclient) if want_advice else None
            report = assess.run_ai_assess(
                oclient, target, judge=judge, advisor=advisor,
                on_event=lambda ph, msg: console.print(f"[muted]· {ph}: {msg}[/muted]"))
        else:
            do_cve = Confirm.ask("Look up candidate CVEs online (NVD)?", default=False)
            do_advice = Confirm.ask("Add an AI remediation plan (local Ollama)?", default=False)
            cve_lookup = expose.nvd_cve_lookup if do_cve else None
            advisor = None
            if do_advice and oclient.is_available():
                advisor = assess.build_advisor(oclient)
            elif do_advice:
                console.print("[warn]Ollama not reachable — skipping the AI advisor.[/warn]")
            report = assess.run_software_assess(
                target, cve_lookup=cve_lookup, advisor=advisor,
                on_event=lambda ph, msg: console.print(f"[muted]· {ph}: {msg}[/muted]"))

        console.print()
        assess.print_report(report, console)
        if Confirm.ask("Save a full Markdown report?", default=False):
            path = Path(Prompt.ask("File path", default="netra-assessment.md"))
            path.write_text(assess.to_markdown(report))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    # -------------------------------------------------------------- ports
    def ports_menu(self) -> None:
        from .tools import ports

        console.print(Panel(
            "TCP connect scan (no root) of a host [bold]you own[/bold]: finds listening "
            "services, grabs banners, extracts versions, and flags exposed "
            "databases/admin services.",
            title="[title] PORT & SERVICE SCAN [/title]", border_style="cyan"))
        if not self._ensure_authorized():
            return
        host = Prompt.ask("Host or IP")
        spec = Prompt.ask("Ports (top | 1-1024 | 22,80,443)", default="top")
        try:
            plist = ports.parse_ports(spec)
        except ValueError as exc:
            console.print(f"[err]{exc}[/err]")
            return
        console.print(f"[muted]Scanning {len(plist)} port(s) on {host} …[/muted]")
        results = ports.scan_host(host, plist)
        ports.print_results(host, results, console)
        if results and Confirm.ask("Save a Markdown report?", default=False):
            path = Path(Prompt.ask("File path", default="netra-ports.md"))
            path.write_text(ports.to_markdown(host, results))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    # -------------------------------------------------------------- dirscan
    def dirscan_menu(self) -> None:
        from .tools import dirscan

        console.print(Panel(
            "Content discovery — probe a site [bold]you own[/bold] for exposed paths "
            "(/.git, /.env, backups, admin panels). Soft-404 aware.",
            title="[title] CONTENT DISCOVERY [/title]", border_style="cyan"))
        if not self._ensure_authorized():
            return
        url = Prompt.ask("Target URL")
        console.print(f"[muted]Probing {len(dirscan.WORDLIST)} paths …[/muted]")
        results = dirscan.scan(url)
        dirscan.print_results(url, results, console)
        if results and Confirm.ask("Save a Markdown report?", default=False):
            path = Path(Prompt.ask("File path", default="netra-dirscan.md"))
            path.write_text(dirscan.to_markdown(url, results))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    # -------------------------------------------------------------- webscan
    def webscan_menu(self) -> None:
        from .tools import webscan

        console.print(Panel(
            "Web-vuln probes ([bold]detection only[/bold]) — reflected XSS, error-based "
            "SQLi, path traversal, open redirect. Give a URL with a query string "
            "(e.g. [bold].../search?q=x[/bold]) so there are parameters to test.",
            title="[title] WEB-VULN PROBES [/title]", border_style="cyan"))
        if not self._ensure_authorized():
            return
        url = Prompt.ask("Target URL")
        console.print("[muted]Probing (detection only) …[/muted]")
        results = webscan.scan(url, on_progress=lambda m: console.print(f"[muted]· {m}[/muted]"))
        webscan.print_results(url, results, console)
        if results and Confirm.ask("Save a Markdown report?", default=False):
            path = Path(Prompt.ask("File path", default="netra-webscan.md"))
            path.write_text(webscan.to_markdown(url, results))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    # -------------------------------------------------------------- exposure
    def exposure_menu(self) -> None:
        from .tools import expose

        console.print(Panel(
            "Blackbox exposure scan — sends HTTP(S) requests to a site [bold]you own[/bold] "
            "and reports what it leaks: software versions, missing security headers, weak "
            "TLS, and candidate CVEs. It reads only what the server discloses — no exploit, "
            "no login, no source code.",
            title="[title] EXPOSURE SCAN [/title]", border_style="cyan"))
        if not self._ensure_authorized():
            return

        url = Prompt.ask("Target URL (you own / are cleared to test)",
                         default="http://127.0.0.1:8700")
        do_cve = Confirm.ask("Look up candidate CVEs online (NVD)?", default=False)
        do_advice = Confirm.ask("Generate an AI remediation plan (local Ollama)?", default=False)

        cve_lookup = expose.nvd_cve_lookup if do_cve else None
        advisor = None
        if do_advice:
            from .ai.ollama_client import OllamaClient
            client = OllamaClient()
            if client.is_available():
                advisor = expose.build_advisor(client)
            else:
                console.print("[warn]Ollama not reachable — skipping the AI advisor.[/warn]")

        report = expose.run_expose(
            url, cve_lookup=cve_lookup, advisor=advisor,
            on_progress=lambda m: console.print(f"[muted]{m}[/muted]"))
        console.print()
        self._show_exposure(report, expose)

    def _show_exposure(self, report, expose) -> None:
        if report.error:
            console.print(f"[err]{report.error}[/err]")
            return
        grade_color = {"A": "ok", "B": "ok", "C": "warn", "D": "err", "F": "err"}.get(
            report.grade, "muted")
        console.print(Panel(
            f"[accent]{report.final_url or report.url}[/accent]  (HTTP {report.status})   "
            f"hygiene grade [{grade_color}]{report.grade}[/{grade_color}]",
            border_style=grade_color))
        if report.products:
            console.print("[muted]Detected software:[/muted] "
                          + ", ".join(f"{n} {v}" for n, v in report.products))

        table = Table(title="Findings", border_style="magenta")
        table.add_column("Severity", style="accent")
        table.add_column("Category", style="muted")
        table.add_column("Finding")
        table.add_column("Fix", style="muted")
        sev_color = {"critical": "err", "high": "err", "medium": "warn",
                     "low": "info", "info": "muted"}
        for f in report.sorted_findings:
            c = sev_color.get(f.severity, "muted")
            table.add_row(f"[{c}]{f.severity.upper()}[/{c}]", f.category,
                          f.title, f.recommendation)
        if report.findings:
            console.print(table)
        else:
            console.print("[ok]No issues found by the checks run.[/ok] "
                          "[muted](blackbox recon — absence of evidence isn't proof)[/muted]")

        if report.advice:
            console.print(Panel(report.advice, title="[title] REMEDIATION PLAN [/title]",
                                border_style="cyan"))

        if Confirm.ask("Save a full Markdown report?", default=False):
            path = Path(Prompt.ask("File path", default="netra-exposure.md"))
            path.write_text(expose.to_markdown(report))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    # ---------------------------------------------------------- system check
    def system_check(self) -> None:
        from .ai.ollama_client import OllamaClient

        table = Table(title="System check", border_style="cyan")
        table.add_column("Check", style="info")
        table.add_column("Status")

        def row(name, ok, note=""):
            mark = "[ok]OK[/ok]" if ok else "[err]no[/err]"
            table.add_row(name, f"{mark} {note}".strip())

        row("Running as root/admin", is_root(),
            "" if is_root() else "[muted](ARP scan/spoof and DNS :53 need it)[/muted]")
        for mod in ("scapy", "rich"):
            try:
                __import__(mod)
                row(f"Python package: {mod}", True)
            except ImportError:
                row(f"Python package: {mod}", False, "pip install " + mod)
        for mod, label in (("mitmproxy", "mitmproxy"), ("dnslib", "dnslib")):
            try:
                __import__(mod)
                row(f"Python package: {label}", True, "[muted](cross-platform MITM)[/muted]")
            except ImportError:
                row(f"Python package: {label}", False, 'pip install -e ".[mitm]"')
        client = OllamaClient()
        if client.is_available():
            row("Ollama server", True, f"models: {', '.join(client.list_models()) or 'none pulled'}")
        else:
            row("Ollama server", False, "[muted](AI features) https://ollama.com[/muted]")
        console.print(table)

    # -------------------------------------------------------------- helpers
    def _ensure_authorized(self) -> bool:
        if self.authorized:
            return True
        self.authorized = require_authorization(interactive=True)
        return self.authorized

    def _platform_notice(self) -> None:
        notes = []
        notes.append("The HTTP(S) sniffer, injector and interceptor run as a proxy on any OS "
                     "— point the victim's proxy here (install the mitmproxy CA for HTTPS).")
        if not is_root():
            notes.append("Not running as root/admin: ARP scan/spoof (raw sockets) and binding "
                         "DNS on :53 will fail. Re-run elevated, or use a high DNS port to test.")
        if notes:
            console.print(Panel("\n".join(f"• {n}" for n in notes),
                                title="[title] HEADS UP [/title]", border_style="yellow"))


def launch() -> None:
    try:
        NetraApp().run()
    except (KeyboardInterrupt, EOFError):
        console.print("\n[muted]Interrupted. Bye.[/muted]")
