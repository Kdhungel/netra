# Netra — notes & reference

Freeform reference: how to run things, the roadmap, and gotchas. For dated
history see [`LOG.md`](LOG.md); for *why* a choice was made see
[`DECISIONS.md`](DECISIONS.md).

---

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[ai,dev]"
python -m netra          # TUI; or `netra web` for the browser app
pytest                    # 27 passing
```

AI side needs a local Ollama:

```bash
ollama serve
ollama pull qwen3:8b
export NETRA_MODEL=qwen3:8b      # optional; picks model without a flag
```

## Roadmap (next builds, in order of portfolio value)

1. **LLM-judge** for the fuzzy guardrail-bypass probes — teaches eval design and
   closes the `INCONCLUSIVE` gap (see [D-003](DECISIONS.md)).
2. **Prompt fuzzing / mutation + multi-turn attacks** in the red-team engine.
3. **Defensive detection mode** — detect ARP spoofing / HTTP injection — to show
   red + blue skills in one tool.

## Gotchas / lessons

- **Rename the project folder only when no editor/tool has it open.** A tool
  anchored to the old path gets stranded. Order: close it → rename → reopen.
- The HTTP(S) tools (sniffer, injector, interceptor) run as a **mitmproxy**
  proxy and the DNS spoofer is a **dnslib** resolver — all cross-platform. The
  ARP scanner/spoofer use Scapy and need root + a pcap driver. `System check`
  reports what the current machine supports.
- Active tools refuse to run headless without `--i-am-authorized`; the TUI shows
  a non-skippable authorization gate before any active module.

## Repo / remote facts

- GitHub: `Kdhungel/netra` (renamed from `Penetration-Testing-Tool`), public,
  default branch `main`.
- The 2024 flat-scripts commit is the repo root; the Netra rebuild sits on top.
- Old Bitbucket `whackhack` remote is retired (not used anymore).
