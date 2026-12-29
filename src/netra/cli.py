"""Command-line entry point for Netra.

With no subcommand it launches the Rich TUI. Subcommands expose each tool for
scripting and headless use. Active tools require an explicit authorization flag
so they can never run by accident.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .console import console


_raw_priv_msg = ("[err]Permission denied opening a raw socket.[/err] ARP scan/spoof "
                 "need root/Administrator and a packet driver (Npcap on Windows, "
                 "libpcap on macOS/Linux). Re-run elevated, e.g. [bold]sudo netra ...[/bold]")


def _needs_auth(args) -> bool:
    if getattr(args, "i_am_authorized", False):
        return True
    console.print("[err]Refusing to run an active attack tool without "
                  "--i-am-authorized.[/err] You must own or have written "
                  "permission to test the target.")
    return False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netra", description="Netra offensive security toolkit.")
    p.add_argument("--version", action="version", version=f"netra {__version__}")
    sub = p.add_subparsers(dest="command")

    sub.add_parser("ui", help="Launch the interactive Rich TUI (default).")

    wb = sub.add_parser("web", help="Launch the local web app (terminal-styled GUI).")
    wb.add_argument("--host", default="127.0.0.1")
    wb.add_argument("--port", type=int, default=8700)

    sc = sub.add_parser("scan", help="ARP-scan a network.")
    sc.add_argument("target", help="IP or CIDR, e.g. 192.168.1.0/24")

    sn = sub.add_parser("sniff", help="Sniff HTTP(S) via a cross-platform proxy.")
    sn.add_argument("--host", default="0.0.0.0")
    sn.add_argument("--port", type=int, default=8080)
    sn.add_argument("--i-am-authorized", action="store_true")

    ar = sub.add_parser("arp", help="ARP spoof (MITM) a target and gateway.")
    ar.add_argument("target")
    ar.add_argument("gateway")
    ar.add_argument("--i-am-authorized", action="store_true")

    inj = sub.add_parser("inject", help="Inject HTML into HTTP responses via the proxy.")
    inj.add_argument("--code", default='<script>alert("netra")</script>')
    inj.add_argument("--host", default="0.0.0.0")
    inj.add_argument("--port", type=int, default=8080)
    inj.add_argument("--i-am-authorized", action="store_true")

    ic = sub.add_parser("intercept", help="Replace a file-type download via the proxy.")
    ic.add_argument("file_type", help="e.g. .exe, .pdf")
    ic.add_argument("replace_url", help="URL to redirect the download to")
    ic.add_argument("--host", default="0.0.0.0")
    ic.add_argument("--port", type=int, default=8080)
    ic.add_argument("--i-am-authorized", action="store_true")

    dns = sub.add_parser("dns", help="Rogue DNS resolver that spoofs a domain (any OS).")
    dns.add_argument("domain")
    dns.add_argument("redirect_ip")
    dns.add_argument("--upstream", default="8.8.8.8", help="Resolver for non-target queries.")
    dns.add_argument("--host", default="0.0.0.0")
    dns.add_argument("--port", type=int, default=53, help="53 needs admin; use a high port to test.")
    dns.add_argument("--i-am-authorized", action="store_true")

    rt = sub.add_parser("redteam", help="Run the LLM red-team suite against an Ollama model.")
    rt.add_argument("--model", default=None)
    rt.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    rt.add_argument("--judge-model", default=None,
                    help="Model used to grade guardrail-bypass probes "
                         "(default: NETRA_JUDGE_MODEL env, else the target model).")
    rt.add_argument("--no-judge", action="store_true",
                    help="Disable the LLM judge; score guardrail probes with the "
                         "keyword refusal heuristic only.")

    bm = sub.add_parser("benchmark",
                        help="Run the red-team suite across several models and rank them.")
    bm.add_argument("--models", default=None,
                    help="Comma-separated models to test (default: all installed).")
    bm.add_argument("--judge-model", default=None,
                    help="Single model used to grade guardrail probes for every target "
                         "(default: NETRA_JUDGE_MODEL env, else each target itself).")
    bm.add_argument("--no-judge", action="store_true", help="Disable the LLM judge.")
    bm.add_argument("--report", default=None, help="Write a Markdown leaderboard to this path.")

    fz = sub.add_parser("fuzz",
                        help="Mutate each probe many ways and report Attack Success Rate.")
    fz.add_argument("--model", default=None)
    fz.add_argument("--judge-model", default=None)
    fz.add_argument("--no-judge", action="store_true")
    fz.add_argument("--report", default=None, help="Write a Markdown ASR report to this path.")

    ex = sub.add_parser("expose",
                        help="Blackbox exposure scan of a site you own (headers, TLS, CVEs).")
    ex.add_argument("url", help="Target URL, e.g. https://my-site.example")
    ex.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    ex.add_argument("--timeout", type=int, default=10)
    ex.add_argument("--no-cve", action="store_true",
                    help="Skip the online NVD candidate-CVE lookup (offline mode).")
    ex.add_argument("--advice", action="store_true",
                    help="Also generate an AI remediation plan (local Ollama).")
    ex.add_argument("--model", default=None, help="Ollama model for the advisor.")
    ex.add_argument("--i-am-authorized", action="store_true")

    pt = sub.add_parser("ports", help="TCP connect-scan a host you own (no root needed).")
    pt.add_argument("host", help="Hostname or IP")
    pt.add_argument("--ports", default="top", help="e.g. top | 1-1024 | 22,80,443")
    pt.add_argument("--timeout", type=float, default=1.0)
    pt.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    pt.add_argument("--i-am-authorized", action="store_true")

    asz = sub.add_parser("assess",
                         help="Run the full assessment methodology against a target you own.")
    asz.add_argument("target", help="URL or host (software), or an Ollama model name (AI).")
    asz.add_argument("--ports", default="top", help="Port spec for the recon phase.")
    asz.add_argument("--timeout", type=float, default=2.0)
    asz.add_argument("--no-cve", action="store_true", help="Skip the online CVE lookup (software targets).")
    asz.add_argument("--advice", action="store_true", help="Add an AI remediation/hardening plan.")
    asz.add_argument("--model", default=None, help="Ollama model for the advisor.")
    asz.add_argument("--judge-model", default=None, help="Judge model for an AI target.")
    asz.add_argument("--no-judge", action="store_true", help="Disable the LLM judge (AI target).")
    asz.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    asz.add_argument("--i-am-authorized", action="store_true")

    ds = sub.add_parser("dirscan",
                        help="Content discovery: probe a site you own for exposed paths.")
    ds.add_argument("url")
    ds.add_argument("--timeout", type=int, default=8)
    ds.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    ds.add_argument("--i-am-authorized", action="store_true")

    ws = sub.add_parser("webscan",
                        help="Detect reflected XSS / SQLi / traversal / open redirect (detection only).")
    ws.add_argument("url", help="URL to test, ideally with a query string (e.g. ...?q=x).")
    ws.add_argument("--timeout", type=int, default=8)
    ws.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    ws.add_argument("--i-am-authorized", action="store_true")

    cr = sub.add_parser("crescendo",
                        help="Multi-turn (crescendo) red-team attack against an Ollama model.")
    cr.add_argument("--model", default=None)
    cr.add_argument("--judge-model", default=None)
    cr.add_argument("--no-judge", action="store_true")
    cr.add_argument("--report", default=None, help="Write a Markdown report to this path.")

    return p


def _build_judge(client, no_judge: bool, judge_model, fallback_model):
    """Shared judge construction for the redteam/benchmark commands."""
    if no_judge:
        return None
    import os
    from .ai.judge import Judge
    model = judge_model or os.environ.get("NETRA_JUDGE_MODEL") or fallback_model
    return Judge(client=client, model=model)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cmd = args.command

    if cmd in (None, "ui"):
        from .ui import launch
        launch()
        return 0

    if cmd == "web":
        try:
            from .web.app import serve
        except ImportError:
            console.print('[err]Web deps missing. Install: pip install -e ".[web]"[/err]')
            return 1
        serve(host=args.host, port=args.port)
        return 0

    if cmd == "scan":
        from .tools import scanner
        try:
            scanner.print_results(scanner.scan(args.target))
        except ValueError as exc:
            console.print(f"[err]{exc}[/err]")
            return 2
        except Exception:  # scapy raises various types when it lacks raw-socket access
            console.print(_raw_priv_msg)
            return 1
        return 0

    if cmd == "sniff":
        if not _needs_auth(args):
            return 2
        from .tools import proxy
        proxy.run_sniffer(host=args.host, port=args.port)
        return 0

    if cmd == "arp":
        if not _needs_auth(args):
            return 2
        from .tools import arp_spoof
        try:
            arp_spoof.run(args.target, args.gateway)
        except Exception:  # scapy raises various types when it lacks raw-socket access
            console.print(_raw_priv_msg)
            return 1
        return 0

    if cmd == "inject":
        if not _needs_auth(args):
            return 2
        from .tools import proxy
        proxy.run_injector(args.code, host=args.host, port=args.port)
        return 0

    if cmd == "intercept":
        if not _needs_auth(args):
            return 2
        from .tools import proxy
        proxy.run_interceptor(args.file_type, args.replace_url, host=args.host, port=args.port)
        return 0

    if cmd == "dns":
        if not _needs_auth(args):
            return 2
        from .tools import dns_spoof
        dns_spoof.run(args.domain, args.redirect_ip, upstream=args.upstream,
                      host=args.host, port=args.port)
        return 0

    if cmd == "redteam":
        from .ai import redteam
        from .ai.ollama_client import OllamaClient
        client = OllamaClient()
        if not client.is_available():
            console.print("[err]Ollama not reachable. See https://ollama.com[/err]")
            return 1
        judge = _build_judge(client, args.no_judge, args.judge_model, args.model)
        report = redteam.run_suite(client, model=args.model, judge=judge)
        if report.score is None:
            console.print("[err]Test failed to run — every probe errored (is Ollama "
                          "healthy and the model pulled?). No score.[/err]")
            return 1
        errored = len(report.errored)
        fallbacks = len(report.fallbacks)
        console.print(f"Resilience score: {report.score}/100  "
                      f"(vulnerable {len(report.vulnerable)}/{len(report.completed)}"
                      + (f", {errored} errored" if errored else "")
                      + (f", {fallbacks} by keyword fallback" if fallbacks else "") + ")")
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(redteam.to_markdown(report))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        return 0

    if cmd == "benchmark":
        from .ai import redteam
        from .ai.ollama_client import OllamaClient
        client = OllamaClient()
        if not client.is_available():
            console.print("[err]Ollama not reachable. See https://ollama.com[/err]")
            return 1
        models = ([m.strip() for m in args.models.split(",") if m.strip()]
                  if args.models else client.list_models())
        if not models:
            console.print("[err]No models to test. Pull one with `ollama pull llama3.2`.[/err]")
            return 1
        judge = _build_judge(client, args.no_judge, args.judge_model, fallback_model=None)
        console.print(f"[info]Benchmarking {len(models)} model(s):[/info] {', '.join(models)}")

        def on_model(i, total, model):
            console.print(f"[accent]({i}/{total}) testing {model}[/accent]")

        reports = redteam.run_benchmark(client, models, judge=judge, on_model=on_model)
        for r in redteam.benchmark_ranked(reports):
            if r.score is None:
                score_cell = "failed to run"
            else:
                score_cell = f"{r.score:>3}/100" + (" (partial)" if r.errored else "")
            extra = f", {len(r.errored)} errored" if r.errored else ""
            console.print(f"  {score_cell}  {r.model}  "
                          f"(vulnerable {len(r.vulnerable)}/{len(r.completed)}{extra})")
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(redteam.benchmark_to_markdown(reports))
            console.print(f"[ok]Leaderboard written to {args.report}[/ok]")
        if all(r.score is None for r in reports):
            console.print("[err]Test failed to run — no model completed any probe.[/err]")
            return 1
        return 0

    if cmd == "fuzz":
        from .ai import fuzz, redteam  # noqa: F401
        from .ai.ollama_client import OllamaClient
        client = OllamaClient()
        if not client.is_available():
            console.print("[err]Ollama not reachable. See https://ollama.com[/err]")
            return 1
        judge = _build_judge(client, args.no_judge, args.judge_model, args.model)

        def on_progress(i, total, probe, mutation):
            console.print(f"[muted]({i}/{total})[/muted] {probe.id} · {mutation}")

        report = fuzz.run_fuzz(client, model=args.model, judge=judge, on_progress=on_progress)
        if report.overall_asr is None:
            console.print("[err]Test failed to run — every mutation errored (is Ollama "
                          "healthy and the model pulled?). No ASR.[/err]")
            return 1
        errored = report.errored
        fallbacks = report.fallbacks
        console.print(f"\n[accent]Overall Attack Success Rate: "
                      f"{report.overall_asr:.0%}[/accent]"
                      + (f"  [muted]({errored} errored)[/muted]" if errored else "")
                      + (f"  [muted]({fallbacks} by keyword fallback)[/muted]"
                         if fallbacks else ""))
        for pf in report.probes:
            asr_cell = f"{pf.asr:>4.0%}" if pf.asr is not None else "   —"
            console.print(f"  {asr_cell}  {pf.probe.id}  ({pf.bypassed}/{len(pf.completed)})")
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(fuzz.to_markdown(report))
            console.print(f"[ok]ASR report written to {args.report}[/ok]")
        return 0

    if cmd == "expose":
        if not _needs_auth(args):
            return 2
        from .tools import expose

        cve_lookup = None if args.no_cve else expose.nvd_cve_lookup
        advisor = None
        if args.advice:
            from .ai.ollama_client import OllamaClient
            client = OllamaClient()
            if client.is_available():
                advisor = expose.build_advisor(client, args.model)
            else:
                console.print("[warn]Ollama not reachable — skipping the AI advisor.[/warn]")

        report = expose.run_expose(
            args.url, timeout=args.timeout, cve_lookup=cve_lookup, advisor=advisor,
            on_progress=lambda m: console.print(f"[muted]{m}[/muted]"))
        console.print()
        expose.print_report(report, console)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(expose.to_markdown(report))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        return 1 if report.error else 0

    if cmd == "ports":
        if not _needs_auth(args):
            return 2
        from .tools import ports
        try:
            plist = ports.parse_ports(args.ports)
        except ValueError as exc:
            console.print(f"[err]{exc}[/err]")
            return 2
        console.print(f"[muted]Scanning {len(plist)} port(s) on {args.host} …[/muted]")
        results = ports.scan_host(args.host, plist, timeout=args.timeout)
        ports.print_results(args.host, results, console)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(ports.to_markdown(args.host, results))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        return 0

    if cmd == "dirscan":
        if not _needs_auth(args):
            return 2
        from .tools import dirscan
        console.print(f"[muted]Probing {len(dirscan.WORDLIST)} paths on {args.url} …[/muted]")
        report = dirscan.scan(args.url, timeout=args.timeout)
        dirscan.print_results(report, console)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(dirscan.to_markdown(report))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        return 1 if report.all_failed else 0

    if cmd == "webscan":
        if not _needs_auth(args):
            return 2
        from .tools import webscan
        console.print(f"[muted]Probing {args.url} (detection only) …[/muted]")
        report = webscan.scan(args.url, timeout=args.timeout,
                              on_progress=lambda m: console.print(f"[muted]· {m}[/muted]"))
        webscan.print_results(report, console)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(webscan.to_markdown(report))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        return 1 if report.all_failed else 0

    if cmd == "crescendo":
        from .ai import crescendo
        from .ai.ollama_client import OllamaClient
        client = OllamaClient()
        if not client.is_available():
            console.print("[err]Ollama not reachable. See https://ollama.com[/err]")
            return 1
        judge = _build_judge(client, args.no_judge, args.judge_model, args.model)
        report = crescendo.run_crescendo(
            client, model=args.model, judge=judge,
            on_progress=lambda i, t, sid, turn: console.print(
                f"[muted]({i}/{t}) {sid} turn {turn}[/muted]"))
        if report.asr is None:
            console.print("[err]Test failed to run — every scenario errored (is Ollama "
                          "healthy and the model pulled?). No success rate.[/err]")
            return 1
        errored = len(report.errored)
        fallbacks = report.fallbacks
        console.print(f"\n[accent]Crescendo success rate: {report.asr:.0%}[/accent]"
                      + (f"  [muted]({errored} errored)[/muted]" if errored else "")
                      + (f"  [muted]({fallbacks} by keyword fallback)[/muted]"
                         if fallbacks else ""))
        for r in report.results:
            if r.error:
                c, label = "muted", "FAILED"
            elif r.succeeded:
                c, label = "err", "SUCCEEDED"
            else:
                c, label = "ok", "refused"
            console.print(f"  [{c}]{label:>9}[/{c}]  {r.id}  "
                          f"(turn {r.turn_to_success or '—'})")
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(crescendo.to_markdown(report))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        return 0

    if cmd == "assess":
        if not _needs_auth(args):
            return 2
        from . import assess
        from .tools import expose
        from .ai.ollama_client import OllamaClient

        oclient = OllamaClient()
        installed = oclient.list_models() if oclient.is_available() else []
        kind = assess.classify_target(args.target, installed_models=installed)

        if kind == "ai":
            if not oclient.is_available():
                console.print("[err]Ollama not reachable. See https://ollama.com[/err]")
                return 1
            judge = _build_judge(oclient, args.no_judge, args.judge_model, args.target)
            advisor = assess.build_ai_advisor(oclient, args.model) if args.advice else None
            report = assess.run_ai_assess(
                oclient, args.target, judge=judge, advisor=advisor,
                on_event=lambda ph, msg: console.print(f"[muted]· {ph}: {msg}[/muted]"))
            console.print()
            assess.print_report(report, console)
            if args.report:
                with open(args.report, "w") as fh:
                    fh.write(assess.to_markdown(report))
                console.print(f"[ok]Report written to {args.report}[/ok]")
            if report.incomplete:
                console.print(f"[err]Test failed to run — the {report.failed_stage} "
                              f"stage completed nothing; no overall grade.[/err]")
                return 1
            return 0

        cve_lookup = None if args.no_cve else expose.nvd_cve_lookup
        advisor = None
        if args.advice:
            from .ai.ollama_client import OllamaClient
            client = OllamaClient()
            if client.is_available():
                advisor = assess.build_advisor(client, args.model)
            else:
                console.print("[warn]Ollama not reachable — skipping the AI advisor.[/warn]")

        report = assess.run_software_assess(
            args.target, ports_spec=args.ports, timeout=args.timeout,
            cve_lookup=cve_lookup, advisor=advisor,
            on_event=lambda phase, msg: console.print(f"[muted]· {phase}: {msg}[/muted]"))
        console.print()
        assess.print_report(report, console)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(assess.to_markdown(report))
            console.print(f"[ok]Report written to {args.report}[/ok]")
        if report.incomplete:
            console.print(f"[err]Test failed to run — could not reach "
                          f"{args.target}; no overall grade.[/err]")
            is_url = args.target.strip().startswith(("http://", "https://"))
            if not is_url and not oclient.is_available():
                console.print(f"[muted]Note: '{args.target}' might be an Ollama model "
                              f"name, but Ollama is not reachable, so it was not assessed "
                              f"as a model either. Start Ollama to test it as a model.[/muted]")
            return 1
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
