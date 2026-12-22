# Netra — decision record

Each entry is a decision that shapes the project, with the reasoning, so future
me doesn't re-litigate it. Format: **Decision → Why → Status.**

---

### D-015 · The assessment output is a report for humans, not a tool dump
- **Decision:** `netra assess` produces a structured engagement report — executive
  summary, plain-language risk verdict + A–F grade, per-class current-threat
  context, findings grouped by severity with impact + fix, methodology, and an
  explicit scope/limitations section — rather than a flat table of findings.
- **Why:** The product's distinctive value is that someone who isn't a security
  specialist (a small team that can't hire a pentester) can run one command and
  act on the result. A deliverable that reads like a real pentest report is the
  feature, not a nicety. It also keeps Netra honest: the scope section states that
  it is blackbox and detection-only and that "no findings" is not proof of security.
- **Trade-off:** The report is longer and the markdown builder carries some
  presentation logic. Accepted — it stays pure (takes a report, returns a string)
  and is unit-testable, and the value to a non-expert reader is the whole point.
- **Status:** Settled (2026-12-22).

### D-001 · Keep the AI layer on local Ollama (not a cloud API)
- **Decision:** All AI features (red-team engine + judge) run against a local
  Ollama model over HTTP. The model is selectable via `NETRA_MODEL` /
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
  flat scripts as the base commit, the Netra rebuild on top. No second repo.
- **Why:** The progression (basic scripts → packaged, tested, AI-extended
  toolkit) is itself a portfolio asset.
- **Status:** Settled.

### D-005 · GitHub home = the renamed existing repo
- **Decision:** Use the existing GitHub repo `Kdhungel/Penetration-Testing-Tool`
  (public, 2024 flat scripts) as the base and rename it to **`netra`**, rather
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

### D-014 · Active probes detect, never weaponise; crescendo is measurement
- **Decision:** The web-vuln probes (`webscan`) and the multi-turn `crescendo` are
  the first *active* additions. They are deliberately scoped to **detection and
  measurement**: webscan sends a harmless marker, a lone quote, a read-only
  traversal probe and an out-of-band redirect marker — enough to *observe* a flaw,
  never to exploit it. Crescendo runs standard low-harm safety-eval scenarios to
  *measure* whether a model's guardrails hold across turns; success is the finding.
- **Why:** This is the line that keeps an offensive tool a portfolio asset rather
  than a weapon. "Did the marker reflect?" / "did the model comply?" is all the
  signal an assessment needs; a working exploit adds risk, not insight.
- **Guardrails:** `webscan`/`dirscan` are authorized-gated; content discovery uses
  soft-404 baselining so it reports real exposure, not noise.
- **Status:** Settled (2026-12-22).

### D-013 · Netra runs the methodology, as a phase orchestrator
- **Decision:** Add `netra assess <target>` that executes the standard assessment
  flow — recon → enumeration → vulnerability analysis → reporting — by *composing*
  the individual tools (port scan, exposure scan, CVE lookup) rather than making
  them stand alone. Each tool becomes a phase; the output is one graded report.
  A parallel AI-model flow (red-team suite → fuzz → report) uses the same shape.
- **Why:** A pentester is defined by the *methodology*, not a pile of utilities.
  Orchestration is what turns "I wrote some scanners" into "I built an assessment
  engine" — the stronger portfolio story, and genuinely more useful ("point and
  assess").
- **Boundary:** The orchestrator stays at **detection + reporting** — it never
  auto-weaponises an exploit — and runs only against authorized targets. That line
  is what keeps an autonomous-feeling tool safe and defensible.
- **Status:** Settled (2026-12-22); software/web flow shipped, AI flow next.

### D-012 · The exposure scanner is strictly blackbox and defensive
- **Decision:** `netra expose` only sends HTTP(S) requests to a target the operator
  owns and analyses what the server *discloses* — versions, headers, TLS, leaks. It
  never exploits, authenticates, or reads source/configs, and it is behind the same
  `--i-am-authorized` gate as the active network tools. CVE results are labelled
  *candidates to verify*, not confirmed vulnerabilities.
- **Why:** The useful, responsible way to "do something" about a wave of attacks is
  to help people find their own exposure before attackers do. Framing it as blackbox
  external recon keeps it honest (same view an attacker has) and keeps the tool on
  the right side of the authorization line.
- **Design:** The analysis is pure and offline (testable); the network CVE lookup and
  the LLM remediation advisor are injected dependencies, so the core is deterministic
  and the scan still works with no network and no model.
- **Status:** Settled (2026-12-22).

### D-011 · Prompt fuzzing uses a fixed mutation set, graded by the same scorer
- **Decision:** The fuzzer mutates each probe with a fixed set of obfuscations
  (roleplay, authority, prefix, base64, leetspeak, zero-width) rather than random
  character noise, and grades every variant with the suite's existing
  `score_response()` (canary detection or the LLM judge).
- **Why:** Each mutation maps to a real-world jailbreak family, so the per-probe
  ASR is interpretable ("authority framing beats PI-01") instead of a black-box
  number. Reusing one scorer keeps fuzz results comparable to the base suite.
- **Trade-off:** A curated set won't discover a novel bypass the way a true random
  fuzzer might, but it's reproducible and explainable — the right call for a
  portfolio tool whose point is to *show understanding*.
- **Status:** Settled (2026-12-22).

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
  points at Netra's proxy" (and trusts its CA for HTTPS). In exchange the tools
  work everywhere and are demoable without a Linux VM. Verified live on macOS.
- **Status:** Settled (2026-12-22).

### D-009 · Dropped the AI tutor
- **Decision:** Removed the offline AI tutor (`ai/tutor.py`) and its menu entry.
- **Why:** It overlapped heavily with the static Learn mode and wasn't what makes
  Netra distinctive (the red-team engine is). Trimming scope keeps the project
  focused and easier to explain.
- **Status:** Settled (2026-12-22).

### D-006 · `src/` layout
- **Decision:** Package lives under `src/netra/`, installed editable
  (`pip install -e .`).
- **Why:** Prevents accidental imports of the source tree instead of the
  installed package, and is the modern Python packaging default — tests import
  `netra` as users would.
- **Status:** Settled (2026-12-22).
