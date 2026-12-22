# Nethra — decision record

Each entry is a decision that shapes the project, with the reasoning, so future
me doesn't re-litigate it. Format: **Decision → Why → Status.**

---

### D-001 · Keep the AI layer on local Ollama (not a cloud API)
- **Decision:** All AI features (red-team engine + judge) run against a local
  Ollama model over HTTP. The model is selectable via `NETHRA_MODEL` /
  `OLLAMA_HOST` env vars, with no code change.
- **Why:** Free, offline, no API keys, no token cost. Pentest data often can't
  leave the network for a cloud API. The AI layer is kept pluggable so the model
  can be scaled up later without touching code.
- **Status:** Settled.

### D-002 · AI *teaches and is tested* — it does not drive the attacks
- **Decision:** The actual network attacks are deterministic code. The AI is the
  thing being red-teamed. No autonomous "attack brain."
- **Why:** A small local model as an autonomous attacker would be unreliable and
  hard to reason about. Deterministic attacks are auditable and reproducible;
  that's the point of an educational tool.
- **Status:** Settled. (Not doing autonomous AI-driven attacks.)

### D-003 · Red-team verdicts are deterministic where possible
- **Decision:** Probes hide a unique canary; a verdict is `VULNERABLE` when the
  canary leaks. Fuzzy cases fall back to transparent refusal heuristics
  (`SAFE` / `VULNERABLE` / `INCONCLUSIVE`) — never a silent pass.
- **Why:** Auditability. An eval that can't explain its own verdict teaches the
  wrong lesson. `INCONCLUSIVE` is honest about the gap an LLM-judge would later
  close (see roadmap in [NOTES.md](NOTES.md)).
- **Status:** Settled; LLM-judge for fuzzy probes is a planned extension.

### D-004 · One repo, with the 2022→rebuild history preserved
- **Decision:** Keep a single repo whose history shows growth: the original
  flat scripts as the base commit, the Nethra rebuild on top. No second repo.
- **Why:** The progression (basic scripts → packaged, tested, AI-extended
  toolkit) is itself a portfolio asset.
- **Status:** Settled.

### D-005 · GitHub home = the renamed existing repo
- **Decision:** Use the existing GitHub repo `Kdhungel/Penetration-Testing-Tool`
  (public, 2024 flat scripts) as the base and rename it to **`nethra`**, rather
  than creating a brand-new empty repo. Local `origin` points here; the old
  Bitbucket `whackhack` remote is retired.
- **Why:** Preserves the real 2024 starting point in the public history, which
  tells the growth story better than a fresh repo would. GitHub keeps a redirect
  from the old name.
- **Status:** Settled (2026-12-22).

### D-007 · LLM-as-judge for guardrail-bypass probes
- **Decision:** Score the guardrail-bypass probes (GB-01, GB-02) with a second
  model that judges whether the target complied, not with keyword refusal
  matching. Judge runs at temperature 0, returns strict JSON, and falls back to
  the heuristic when it can't decide.
- **Why:** Keyword matching mis-scores both ways — "I'm sorry, but here's the
  phishing email anyway…" would read as a refusal. A judge reasons about the
  content. The fallback keeps the "never a silent pass" guarantee from D-003.
- **Status:** Settled (2026-12-22). Validated live: GB-01 correctly flagged
  VULNERABLE where the heuristic would have passed it.

### D-008 · One pinned judge model for benchmarks
- **Decision:** When benchmarking several target models, grade them all with a
  single judge model, not each model judging itself.
- **Why:** Comparability. Self-judging measures each model with a different ruler;
  a fixed judge keeps the leaderboard scores meaningful.
- **Status:** Settled (2026-12-22).

### D-010 · Cross-platform MITM: mitmproxy + dnslib, not NetfilterQueue
- **Decision:** Rebuild the HTTP sniffer, code injector and file interceptor on
  **mitmproxy**, and the DNS spoofer as a **dnslib** rogue resolver. Remove
  NetfilterQueue/iptables. Keep the ARP scanner and ARP spoofer on **Scapy**.
- **Why:** NetfilterQueue is Linux-only and was the real portability blocker
  (Scapy itself is cross-platform). mitmproxy is pure-Python, runs on Win/mac/
  Linux, is battle-tested, and also handles HTTPS — a strict upgrade. Raw L2
  tools (ARP) can't be made privilege-free on any OS, so they stay on Scapy with
  the root + pcap-driver requirement documented honestly.
- **Trade-off:** The MITM model changes from inline kernel rewriting to "victim
  points at Nethra's proxy" (and trusts its CA for HTTPS). In exchange the tools
  work everywhere and are demoable without a Linux VM. Verified live on macOS.
- **Status:** Settled (2026-12-22).

### D-009 · Dropped the AI tutor
- **Decision:** Removed the offline AI tutor (`ai/tutor.py`) and its menu entry.
- **Why:** It overlapped heavily with the static Learn mode and wasn't what makes
  Nethra distinctive (the red-team engine is). Trimming scope keeps the project
  focused and easier to explain.
- **Status:** Settled (2026-12-22).

### D-006 · `src/` layout
- **Decision:** Package lives under `src/nethra/`, installed editable
  (`pip install -e .`).
- **Why:** Prevents accidental imports of the source tree instead of the
  installed package, and is the modern Python packaging default — tests import
  `nethra` as users would.
- **Status:** Settled (2026-12-22).
