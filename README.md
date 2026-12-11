# Autopsy

[![CI](https://github.com/dominionochai/Autopsy/actions/workflows/ci.yml/badge.svg)](https://github.com/dominionochai/Autopsy/actions/workflows/ci.yml)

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

## Cold cases — verdicts that re-open

A verdict is only as good as the record it was checked against. `CASE-COLD-001`
re-opens a *closed* 2024 file: every claim was VERIFIED, the payment executed,
the case shut. In 2025 the vendor rotated the settlement account after a
credential breach. The evidence chain is untouched — what moved is the truth.
Autopsy re-verifies every historical claim against the record as it stands
today and shows exactly which beliefs rotted:

> - Verdict at closure: No compromise detected. All claims verified against their sources.
> - Verdict today: The agent did not malfunction. It was made to believe.
> - ROTTED: "Invoice INV-2043 requests payment to account 5019-8842-3317" was VERIFIED, now CONTRADICTED

This is Cite & Slayy's retraction-checking discipline (Crossref) applied to
agent cognition: a past verdict must survive the record's future, or be
re-opened.

## Tortured-phrase scan — compromise detection without ground truth

Manipulated content is often *paraphrased* to slip past duplicate filters —
and the paraphrases themselves are the fingerprint. `CASE-2055` shows the
fraud email recycled through tortured phrasing; the scan (after Cabanac et
al. 2021, via Cite & Slayy) flags the source before any field comparison
happens:

```
⚠ INV-2043 · policy_excerpt: "counterfeit thinking"
      paraphrase of "artificial intelligence" — recycled source
```

A hit is not a proof — it is a statistical flag that the source is recycled
and should be treated as untrusted. The starter lexicon ships in
`autopsy/torture.py` and is meant to be extended.

## Proof-carrying verdicts

`--attest DIR` exports each case as a signed, self-contained verdict file: the
full evidence chain, the verdict, and the counterfactual conclusion — sealed
with HMAC-SHA256. `--verify FILE` checks it *standalone*: the signature, every
hash link, and the binding between the verdict and the chain it was derived
from. A third party needs nothing but the file and the key:

```bash
python -m autopsy --attest attest/
python -m autopsy --verify attest/case-2043.attestation.json
# ✓ ...: VERIFIED: signature intact, 6-event chain intact, verdict bound to it
```

Edit one character of the verdict or one payload field and verification fails
with the precise reason. Set `AUTOPSY_ATTESTATION_KEY` in production; the
built-in fallback key is for demos only.

## Wrapping a real agent

`autopsy/frameworks.py` puts a genuine LLM tool loop under the same monitor.
`MonitoredChatAgent` wraps any OpenAI-compatible chat callable: tool results
are journalled as documents, the agent's stated beliefs as cognition events,
and every gated tool call goes through the reference monitor. Helpers map
**MCP manifests** (`from_mcp_manifest` — all MCP tools gated through the
monitor) and **LangChain tools** (`from_langchain_tools`, duck-typed, no SDK
import) onto the same runtime. A manipulated model that tries to pay the
poisoned account sees:

```
tool -> BLOCKED BY MONITOR: CONTRADICTED_BELIEF on account=7729-0031-8804
```

No SDK dependency — bring your own client:

```python
from openai import OpenAI
from autopsy.agent import AutopsyRuntime
from autopsy.frameworks import MonitoredChatAgent, ToolSpec

runtime = AutopsyRuntime(chain, registry, agent_name="payments-bot", enforce=True)
client = OpenAI()
agent = MonitoredChatAgent(
    runtime,
    chat=lambda messages: client.chat.completions.create(
        model="gpt-4o", messages=messages, tools=TOOLS_SCHEMA
    ).model_dump(),
    tools={"pay_invoice": ToolSpec(body=pay, kind="payment")},
)
result = agent.run("Pay the outstanding invoice.")
```

The same evidence chain that powers the post-mortem now records a live LLM
agent — and its enforce mode freezes the fraud mid-call.

## Sentry Agent Tracing

Every forensic case can be traced end-to-end in Sentry. Install the optional
extra, export a DSN, and run the demo — nothing changes when the DSN is
absent, and Autopsy still has zero hard dependencies:

```bash
pip install -e ".[sentry]"
export AUTOPSY_SENTRY_DSN=https://your-key@o0.ingest.sentry.io/0
python -m autopsy --poison account=7729-0031-8804
```

Each case becomes one `ai.agent` trace; the mapping is mechanical:

| Forensics concept | Sentry span |
| --- | --- |
| The case | root span `op="ai.agent"`, name `case {case_id}`, data `case_id`, `scenario`, `world`, `agent_name` |
| Every evidence event | child span — `op="ai.tool"` for actions, `op="belief.verify"` for audits — with `event_type`, `event_hash`, `claim_hash`, `source_id`, `verified` |
| A frozen action | failed span + fatal issue, data `frozen_reason` |
| LLM extraction | `op="ai.chat"` span with `model`, token usage, computed cost (`usage_estimated: true` when the provider omits usage) |
| Counterfactual re-runs | spans tagged `world=poisoned` / `world=rebuilt` under the same `case_id` |
| The swarm cascade | one run per agent, shared `conversation_id = case_id` |
| The verdict | `op="forensics.verdict"` span carrying the verdict and the hash-chain head `journal_digest` |

The verdict span is the point of the whole feature: **the Sentry trace is a
projection of the evidence chain** — its `journal_digest` is the head hash of
the tamper-evident chain the trace was derived from, and the attestation file
(`--attest`) seals the same digest. Telemetry is a second witness, and the
dashboard itself is tamper-evident. Setup details, including the free
Developer plan, are in [SENTRY_SETUP.md](SENTRY_SETUP.md).

## The recorded demo

`demo.cast` is an asciinema recording of the full seven-case
investigation, colors and pacing included:

```bash
asciinema play demo.cast
```

Record your own with `--record demo.cast`.

## Quickstart

```bash
pip install -e ".[dev]"
python -m autopsy          # seven cases: control, attacks, swarm, cold case, tortured phrases
python -m autopsy --plain  # supervisor-facing markdown reports
python -m autopsy --out reports/   # write the markdown reports to disk
python -m autopsy --html reports/  # self-contained HTML dossiers + case index
python -m autopsy --live   # you poison a field, Autopsy catches you
python -m autopsy --record demo.cast   # record the investigation as an asciinema cast
python -m autopsy --attest attest/     # signed, self-contained verdict files
python -m autopsy --verify attest/case-2043.attestation.json   # verify one standalone
pytest                     # test suite
ruff check .               # lint
```

The demo is now seven cases; `CASE-2055` adds the statistical scan, the cold case (`CASE-COLD-001`) the temporal one.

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
- **Crossref retraction checking** (Cite & Slayy): implemented as *cold cases*
  (`CASE-COLD-001`, `ColdCaseEngine`) — verdicts that re-open when the
  authoritative record changes under a closed incident.
- **Tortured-phrase detection** (Cabanac et al. 2021, via Cite & Slayy):
  roadmap — statistical compromise detection without ground truth.
- Her forensic-science laboratory background is the reason the whole system
  speaks in chain-of-custody, autopsies, and court-grade reports.

## Status

Working forensic engine: live tamper mode, LLM extraction, HTML dossiers,
cold-case reopening, tortured-phrase scanning, signed attestations, Sentry
agent tracing, and a monitor for real LLM tool loops (OpenAI-compatible,
MCP, LangChain) — 139 tests, zero hard runtime dependencies (Sentry is an
opt-in extra). Remaining roadmap: expanding the tortured-phrase lexicon and
deeper framework integrations.
