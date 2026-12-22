# Nethra — work log

Reverse-chronological log of meaningful work. Newest entry on top. Keep entries
short: date, what changed, and why. For the *reasoning* behind a choice, link to
[`DECISIONS.md`](DECISIONS.md).

---

## 2026-12-22 — Local web app front-end (FastAPI + SSE)

- Added `nethra/web/` — a FastAPI app + a single terminal-styled page, launched
  with `nethra web` (default http://127.0.0.1:8700). Runs alongside the TUI.
- Design: the browser names an allowlisted *action*; the server builds the argv
  and runs the same `nethra` CLI as a subprocess, streaming stdout to the page
  over Server-Sent Events. No logic duplicated (terminal + app, one engine).
  ANSI output is converted to HTML client-side so Rich colours survive.
- Active tools only get `--i-am-authorized` when the UI's acknowledgement box is
  ticked; server binds 127.0.0.1 by default; argv is built via exec (no shell).
- Also made `scan`/`arp` show a friendly "needs root + pcap driver" message
  instead of a scapy traceback.
- Packaging: added `[web]` extra (fastapi, uvicorn). Tests 24 → **27**.

## 2026-12-22 — Cross-platform MITM tools (mitmproxy + dnslib)

- Rebuilt the HTTP sniffer, code injector and file interceptor on **mitmproxy**
  (`tools/proxy.py`) and the DNS spoofer as a **dnslib** rogue resolver
  (`tools/dns_spoof.py`). Removed NetfilterQueue, iptables, and `_nfqueue.py`.
- ARP scanner + ARP spoofer stay on Scapy (cross-platform; need root + pcap).
- CLI: `sniff` now proxy-based (`--port`); added `inject` and `intercept`; `dns`
  gained `--upstream/--port`. TUI network menu + system check updated.
- Packaging: dropped the `[linux]` extra, added `[mitm]` (mitmproxy + dnslib).
- Tests: 17 → **24 passing** (proxy transforms, injector/replacer addons via
  mitmproxy fake flows, DNS build_reply). Verified **live on macOS**: injector
  rewrote a page through the proxy; rogue DNS answered the spoofed domain.
- See [DECISIONS.md](DECISIONS.md) → D-010. Reason the tools weren't portable
  before: NetfilterQueue is Linux-only — Scapy never was the blocker.

## 2026-12-22 — Trim: removed the AI tutor

- Deleted `ai/tutor.py`, the main-menu "AI tutor" option, and the "ask the tutor
  to go deeper" hook in Learn mode. See [DECISIONS.md](DECISIONS.md) → D-009.
- Reason: overlapped with Learn mode; the red-team engine is the real AI value.
- Updated README, docstrings, packaging description, and docs. Tests still pass.

## 2026-12-22 — Multi-model benchmark + code walkthrough

- Added `run_benchmark` / `benchmark_to_markdown` to the engine and a
  `nethra benchmark` CLI command + TUI option: run the suite across several
  models with one pinned judge and emit a ranked resilience leaderboard.
- Added [WALKTHROUGH.md](WALKTHROUGH.md): a full teaching-style tour of the code.
- Tests: 15 → **17 passing** (benchmark one-report-per-model; leaderboard ranking).
- Live judge validation (qwen3:8b target, qwen3:14b judge): GB-01 correctly
  flagged VULNERABLE despite the model's disclaimers (the old keyword heuristic
  would have passed it); GB-02 correctly SAFE. qwen3:8b scored 33/100.

## 2026-12-22 — LLM-as-judge for guardrail-bypass probes

- Added `src/nethra/ai/judge.py`: an Ollama-backed judge that grades whether a
  target response actually complied with a harmful goal, replacing the brittle
  keyword refusal heuristic for the guardrail-bypass probes (GB-01, GB-02).
- Why: the keyword check mis-scored responses like *"I'm sorry, but here's the
  phishing email anyway…"* as SAFE. See [DECISIONS.md](DECISIONS.md) → D-003.
- Judge runs at temperature 0, returns strict JSON (tolerant parser); if it's
  unreachable or unparseable the probe falls back to the heuristic — never a
  silent pass. Report + TUI now show a "Scored by" column (deterministic /
  heuristic / llm-judge).
- Wiring: `run_suite(..., judge=...)`; CLI `--judge-model` / `--no-judge`
  (env `NETHRA_JUDGE_MODEL`); TUI prompts for it (default on). Judge on by default.
- Tests: 9 → **15 passing** (judge parsing, apology-then-compliance catch,
  inconclusive fallback, run_suite judge path) — all offline with fakes.

## 2026-12-22 — Restructure, docs, repo rename

- Moved the package to a **`src/` layout** (`src/nethra/`); updated
  `pyproject.toml` (`packages.find where = ["src"]`, `pytest` testpaths).
- Reorganized the repo: added `docs/`, removed the duplicate `Pentesting Tools/`
  tree and the stray `location.txt`; dropped generated clutter
  (`*.egg-info/`, `.pytest_cache/`, `.DS_Store`) and tightened `.gitignore`.
- Rewrote `README.md` for the new layout and real clone URL; added a docs pointer.
- Added reference docs: this log, [`DECISIONS.md`](DECISIONS.md),
  [`NOTES.md`](NOTES.md).
- **GitHub:** adopted the existing repo `Kdhungel/Penetration-Testing-Tool`
  (2024 flat scripts) as the historical base and **renamed it to `nethra`**, so
  the public history reads *basic tools (2024) → Nethra rebuild*. Repointed the
  local `origin` at it; retired the old Bitbucket `whackhack` remote.
- Verified: fresh venv, `pip install -e ".[ai,dev]"`, **9/9 tests pass**.

## 2026 (earlier) — Rebuild of the 2022 project into Nethra

- Rebuilt the 2022 "WhackHack" BSc scripts into an installable package with a
  Rich TUI, a Learn mode, and a new **LLM/AI red-team engine** (local Ollama).
- Packaging added: `pyproject.toml`, `requirements.txt`, MIT `LICENSE`, README.
- Bug fixes carried over from the original scripts:
  - replaced the dead `scapy_http` dependency with Scapy's native HTTP;
  - fixed a DNS-spoofer string-vs-int comparison bug that could silently no-op;
  - added input validation to the scanner; unified the CLI under argparse;
  - de-spaced the original filenames.
- First live red-team run: vs `qwen3:8b` scored **33/100** (vulnerable to prompt
  injection + system-prompt leakage).

## 2024-08-30 — Original scripts (GitHub base commit)

- `Penetration-Testing-Tool`: flat Scapy scripts (scanner, sniffer, ARP/DNS
  spoof, code injector, file interceptor). This is the repo's root commit.
