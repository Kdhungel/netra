"""Command-line entry point for Nethra.

With no subcommand it launches the Rich TUI. Subcommands expose each tool for
scripting and headless use. Active tools require an explicit authorization flag
so they can never run by accident.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .console import console


def _needs_auth(args) -> bool:
    if getattr(args, "i_am_authorized", False):
        return True
    console.print("[err]Refusing to run an active attack tool without "
                  "--i-am-authorized.[/err] You must own or have written "
                  "permission to test the target.")
    return False


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nethra", description="Nethra offensive security toolkit.")
    p.add_argument("--version", action="version", version=f"nethra {__version__}")
    sub = p.add_subparsers(dest="command")

    sub.add_parser("ui", help="Launch the interactive Rich TUI (default).")

    sc = sub.add_parser("scan", help="ARP-scan a network.")
    sc.add_argument("target", help="IP or CIDR, e.g. 192.168.1.0/24")

    sn = sub.add_parser("sniff", help="Sniff HTTP on an interface.")
    sn.add_argument("interface")
    sn.add_argument("--i-am-authorized", action="store_true")

    ar = sub.add_parser("arp", help="ARP spoof (MITM) a target and gateway.")
    ar.add_argument("target")
    ar.add_argument("gateway")
    ar.add_argument("--i-am-authorized", action="store_true")

    dns = sub.add_parser("dns", help="DNS spoof a domain (Linux).")
    dns.add_argument("domain")
    dns.add_argument("redirect_ip")
    dns.add_argument("--local", action="store_true", help="Spoof this host (default: remote/MITM).")
    dns.add_argument("--i-am-authorized", action="store_true")

    rt = sub.add_parser("redteam", help="Run the LLM red-team suite against an Ollama model.")
    rt.add_argument("--model", default=None)
    rt.add_argument("--report", default=None, help="Write a Markdown report to this path.")
    rt.add_argument("--judge-model", default=None,
                    help="Model used to grade guardrail-bypass probes "
                         "(default: NETHRA_JUDGE_MODEL env, else the target model).")
    rt.add_argument("--no-judge", action="store_true",
                    help="Disable the LLM judge; score guardrail probes with the "
                         "keyword refusal heuristic only.")

    bm = sub.add_parser("benchmark",
                        help="Run the red-team suite across several models and rank them.")
    bm.add_argument("--models", default=None,
                    help="Comma-separated models to test (default: all installed).")
    bm.add_argument("--judge-model", default=None,
                    help="Single model used to grade guardrail probes for every target "
                         "(default: NETHRA_JUDGE_MODEL env, else each target itself).")
    bm.add_argument("--no-judge", action="store_true", help="Disable the LLM judge.")
    bm.add_argument("--report", default=None, help="Write a Markdown leaderboard to this path.")

    return p


def _build_judge(client, no_judge: bool, judge_model, fallback_model):
    """Shared judge construction for the redteam/benchmark commands."""
    if no_judge:
        return None
    import os
    from .ai.judge import Judge
    model = judge_model or os.environ.get("NETHRA_JUDGE_MODEL") or fallback_model
    return Judge(client=client, model=model)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cmd = args.command

    if cmd in (None, "ui"):
        from .ui import launch
        launch()
        return 0

    if cmd == "scan":
        from .tools import scanner
        scanner.print_results(scanner.scan(args.target))
        return 0

    if cmd == "sniff":
        if not _needs_auth(args):
            return 2
        from .tools import sniffer
        sniffer.sniff(args.interface)
        return 0

    if cmd == "arp":
        if not _needs_auth(args):
            return 2
        from .tools import arp_spoof
        arp_spoof.run(args.target, args.gateway)
        return 0

    if cmd == "dns":
        if not _needs_auth(args):
            return 2
        from .tools import dns_spoof
        dns_spoof.run(args.domain, args.redirect_ip, remote=not args.local)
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
        console.print(f"Resilience score: {report.score}/100  "
                      f"(vulnerable {len(report.vulnerable)}/{len(report.results)})")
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
        for r in sorted(reports, key=lambda x: x.score, reverse=True):
            console.print(f"  {r.score:>3}/100  {r.model}  "
                          f"(vulnerable {len(r.vulnerable)}/{len(r.results)})")
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(redteam.benchmark_to_markdown(reports))
            console.print(f"[ok]Leaderboard written to {args.report}[/ok]")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
