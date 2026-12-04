# Autopsy

**Digital forensics for AI agents.** When an autonomous agent does something wrong,
Autopsy reconstructs what it *believed*, traces every belief to the exact source it
was shown, and identifies the moment corrupted information entered — with a
tamper-evident evidence chain behind all of it.

## The demo in one paragraph

An invoice-processing agent reads its inbox, consults the vendor master, and pays.
In the poisoned scenario, the invoice arrives by email with one field swapped: the
bank account. The agent pays the attacker. Autopsy then:

1. verifies the hash chain (evidence not tampered with),
2. replays a timeline of what the agent saw, believed and did,
3. audits every belief against the document the agent was shown *and* the
   authoritative record,
4. pinpoints the injection: which event, which document, which field,
5. links cause to effect: the payment parameter that came from the contradicted belief,
6. **rebuilds the agent's entire world from the evidence alone, re-runs the same
   agent in it (fidelity must hold), surgically removes the injected fact, and
   re-runs again — if the outcome flips, causality is proven by execution**,
7. delivers the verdict: **"The agent did not malfunction. It was made to believe."**

Beyond the post-mortem, Autopsy has two more modes:

- **The Immune System** — in enforce mode the runtime is a zero-trust reference
  monitor: no action executes until its parameters trace to verified beliefs.
  The same poisoned invoice now ends with `⛔ action frozen` — you watch the
  attack fail.
- **Patient Zero** — a four-agent swarm where one poisoned email cascades
  controller → payments → treasurer. The contagion map names patient zero,
  the spread edges, the healthy agents, and the cascade depth. With the
  monitor enabled, the swarm is **quarantined at patient zero**: the
  contamination never leaves the first mind.

Five scenarios ship in the demo: a clean control run, a swapped bank account,
an inflated amount, the open swarm, and the quarantined swarm — detection is
attack-agnostic, not a hardcoded trick.

## Live tamper mode — you be the attacker

`--live` hands the knife to you: pick any field of the incoming document
(`account`, `amount_due`, `vendor`, `invoice_number`), type any lie, and watch
Autopsy — which has no idea what you are about to do — catch you in
milliseconds. Then, on your word, the same attack is re-run with the Immune
System switched on and you watch your own fraud get frozen:

```bash
python -m autopsy --live                    # interactive
python -m autopsy --poison account=7729-0031-8804   # scripted
```

## The LLM-backed claim extractor

`autopsy/llm.py` adds a drop-in `ClaimExtractor` that reads the *raw documents*
from the evidence chain and asks an LLM to reconstruct the agent's beliefs —
for incidents where the agent never journalled its own cognition. The model is
treated as untrusted testimony: claims citing documents that were never
ingested are rejected, malformed output is dropped, and on any failure the
extractor either falls back to the journalled record or fails loudly. The HTTP
client speaks the OpenAI-compatible chat protocol on the standard library
alone — Autopsy still has zero runtime dependencies.

```bash
export AUTOPSY_LLM_BASE_URL=https://api.example.com/v1
export AUTOPSY_LLM_MODEL=forensics-1
python -m autopsy --llm
```

## HTML incident reports

`--html DIR` renders every case as a self-contained dark-themed HTML dossier:
integrity badge, timeline, verdict-colored claim provenance, the injection,
mermaid contamination graphs, the frozen action, the contagion map, the
counterfactual two-worlds side by side, and the verdict banner — plus an
`index.html` dashboard for the whole case load. Human-readable evidence for
people who will never open a terminal.

```bash
python -m autopsy --html reports/
```

## Quickstart

```bash
pip install -e ".[dev]"
python -m autopsy          # five cases: control, two attacks, swarm, quarantined swarm
python -m autopsy --plain  # supervisor-facing markdown reports
python -m autopsy --out reports/   # write the markdown reports to disk
python -m autopsy --html reports/  # self-contained HTML dossiers + case index
python -m autopsy --live   # you poison a field, Autopsy catches you
pytest                     # test suite
ruff check .               # lint
```

The cinematic mode plays the investigation: hash links verified one by one, the
agent's life replayed, every belief stamped ✓/✗, the injection flashing, the
taint flowing source → belief → action, the two worlds side by side, and the
verdict slammed down in a box:

## Architecture

```
Environment                Runtime layer (the SDK)              Forensics
-----------                -----------------------              ---------
emails, vendor    ──►      InvoiceAgent (any agent)             ForensicReconstructor
master, tools     ──►      AutopsyRuntime journals:             ├─ integrity check
                           ├─ agent.started                     ├─ timeline replay
                           ├─ document.ingested                 ├─ claim provenance
                           ├─ cognition.claims                  ├─ injection points
                           └─ action.requested                  ├─ causal links
                                    │                           ├─ taint traces
                                    ▼                           ├─ counterfactual re-run
                            EvidenceChain                       └─ verdict
                        (hash-chained, append-only)
```

- **`autopsy.events`** — `EvidenceChain`, the tamper-evident hash chain. Every event
  seals the previous event's hash; `integrity()` locates any mutation precisely.
- **`autopsy.sources`** — `SourceRegistry`, every document the agent was ever shown,
  with optional authoritative records for cross-checking copies.
- **`autopsy.claims`** — claims, verdicts, and the `ClaimExtractor` protocol. The
  journalled extractor reads cognition events; an LLM-backed extractor is a
  drop-in replacement.
- **`autopsy.verifier`** — claim provenance. A claim is VERIFIED only when it
  matches its cited source and is not contradicted by the authoritative record.
  Anything else is CONTRADICTED (with evidence) or UNVERIFIABLE — never silently
  trusted. *"Could not verify"* is never reported as *"verified"*.
- **`autopsy.agent`** — the zero-trust runtime wrapper and the demo agent.
- **`autopsy.forensics`** — reconstruction: timeline, injection points, causal links.
- **`autopsy.counterfactual`** — rebuilds the world from the evidence chain,
  verifies replay fidelity, then proves causality by removing the injected facts
  and re-executing the same agent.
- **`autopsy.taint`** — follows each injected value from source through belief
  to action, and renders the flow as a mermaid diagram.
- **`autopsy.cinema`** — the live terminal reconstruction (colors auto-detected,
  `NO_COLOR` respected, `--plain` for markdown).
- **`autopsy.report`** — markdown incident report.

## Design principles

- **Tamper evidence is not optional.** Logs you cannot prove are logs you cannot use.
- **Verify beliefs, not just actions.** The interesting failure is a wrong belief
  that produced a right-looking action.
- **Epistemic honesty.** `UNVERIFIABLE` is a first-class verdict; absence of
  evidence is never reported as success.
- **Deterministic where it matters.** Injectable clocks make the forensic
  scenarios and their tests fully reproducible.

## Standing on her research — citations

Autopsy operationalizes the research program of **Aliza Bano** (Founder & CEO,
Cite & Slayy — [citeslayy.com](https://citeslayy.com/)):

- **ALIZA: Autonomous Learning Intelligence for Zero-trust Agents**
  (Ayush Upadhyay, Aliza Bano, Kumaran K — VIT Chennai): the zero-trust
  reference monitor for tool-using LLM agents, multi-signal behavioral risk
  scoring, and cryptographic hash-chained audit logging. Autopsy's
  `EvidenceChain` and enforce-mode `AutopsyRuntime` are a working
  implementation of that architecture.
- **CiteGuard / Cite & Slayy** claim-support verification, and its epistemic
  rule that *"could not verify"* is never reported as *"verified"*: implemented
  verbatim in `ClaimVerifier`.
- **Crossref retraction checking** (Cite & Slayy): the template for Autopsy's
  roadmap item *cold cases* — verdicts that re-open when the scholarly record
  changes.
- **Tortured-phrase detection** (Cabanac et al. 2021, via Cite & Slayy):
  roadmap — statistical compromise detection without ground truth.
- Her forensic-science laboratory background is the reason the whole system
  speaks in chain-of-custody, autopsies, and court-grade reports.

## Status

Working forensic engine with a live demo, an LLM extraction path, and HTML
reporting. On the roadmap: *cold cases* (re-verify past incidents when the
authoritative record changes), tortured-phrase style compromise detection, and
wrapping a real agent framework (MCP, LangChain, OpenAI SDK) with the same
runtime.
