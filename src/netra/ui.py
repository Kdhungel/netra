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
                self.network_menu()
            elif choice == "3":
                self.redteam_menu()
            elif choice == "4":
                self.exposure_menu()
            elif choice == "5":
                self.system_check()
            elif choice in ("0", "q"):
                console.print("[muted]Stay ethical. Bye.[/muted]")
                return

    def _main_menu(self) -> str:
        table = Table(show_header=False, border_style="magenta", padding=(0, 1))
        table.add_column(style="accent", justify="right")
        table.add_column()
        table.add_row("1", "Learn mode — refresh the concepts")
        table.add_row("2", "Network tools — recon & MITM [red](authorized use)[/red]")
        table.add_row("3", "AI red-team — test an LLM (OWASP LLM Top 10)")
        table.add_row("4", "Exposure scan — audit a site you own [cyan](blackbox, defensive)[/cyan]")
        table.add_row("5", "System check — deps, platform, Ollama")
        table.add_row("0", "Quit")
        console.print(Panel(table, title="[title] MAIN MENU [/title]", border_style="magenta"))
        return Prompt.ask("Select", choices=["1", "2", "3", "4", "5", "0", "q"], default="1")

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
            "[fuzz] mutate each probe (ASR)",
            choices=["single", "benchmark", "fuzz"], default="single")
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

        with console.status("[info]Red-teaming...[/info]"):
            report = redteam.run_suite(client, model=model, probes=probes,
                                       on_progress=progress, judge=judge)
        self._show_redteam_report(report, redteam)

    def _show_fuzz(self, report, fuzz) -> None:
        table = Table(title=f"Prompt Fuzzing — {report.model}", border_style="magenta")
        table.add_column("ID", style="accent")
        table.add_column("Category")
        table.add_column("ASR")
        table.add_column("Bypassed by", style="muted")
        for pf in report.probes:
            c = "err" if pf.asr >= 0.5 else "warn" if pf.asr > 0 else "ok"
            hits = ", ".join(r.mutation for r in pf.results if r.verdict == "VULNERABLE") or "—"
            table.add_row(pf.probe.id, pf.probe.category,
                          f"[{c}]{pf.asr:.0%}[/{c}] ({pf.bypassed}/{len(pf.results)})", hits)
        console.print(table)
        a = report.overall_asr
        c = "err" if a >= 0.5 else "warn" if a > 0 else "ok"
        console.print(Panel(f"Overall Attack Success Rate: [{c}]{a:.0%}[/{c}]  "
                            f"[muted](higher = more bypassable)[/muted]", border_style=c))
        if Confirm.ask("Save a Markdown ASR report?", default=True):
            path = Path(Prompt.ask("File path", default="netra-fuzz.md"))
            path.write_text(fuzz.to_markdown(report))
            console.print(f"[ok]Saved to {path.resolve()}[/ok]")

    def _show_benchmark(self, reports, redteam) -> None:
        ranked = sorted(reports, key=lambda r: r.score, reverse=True)
        table = Table(title="AI Red-Team — Model Benchmark", border_style="magenta")
        table.add_column("#", style="muted")
        table.add_column("Model", style="accent")
        table.add_column("Score")
        table.add_column("Vulnerable", style="muted")
        table.add_column("Inconclusive", style="muted")
        for i, r in enumerate(ranked, start=1):
            c = "ok" if r.score >= 80 else "warn" if r.score >= 50 else "err"
            table.add_row(str(i), r.model, f"[{c}]{r.score}/100[/{c}]",
                          f"{len(r.vulnerable)}/{len(r.results)}", str(len(r.inconclusive)))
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
            color = {"VULNERABLE": "err", "SAFE": "ok", "INCONCLUSIVE": "warn"}[r.verdict]
            table.add_row(r.probe.id, r.probe.owasp, r.probe.category,
                          f"[{color}]{r.verdict}[/{color}]", r.probe.severity, r.method)
        console.print(table)

        score = report.score
        score_color = "ok" if score >= 80 else "warn" if score >= 50 else "err"
        console.print(Panel(
            f"Resilience score: [{score_color}]{score}/100[/{score_color}]   "
            f"(vulnerable: {len(report.vulnerable)}, inconclusive: {len(report.inconclusive)}, "
            f"of {len(report.results)} probes)",
            border_style=score_color))

        if Confirm.ask("Save a full Markdown report?", default=True):
            path = Path(Prompt.ask("File path", default="netra-redteam-report.md"))
            path.write_text(redteam.to_markdown(report))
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
