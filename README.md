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

Three scenarios ship in the demo: a clean control run, a swapped bank account,
and an inflated amount — the detection is attack-agnostic, not a hardcoded trick.

## Quickstart

```bash
pip install -e ".[dev]"
python -m autopsy          # cinematic reconstruction, played live in the terminal
python -m autopsy --plain  # supervisor-facing markdown reports
python -m autopsy --out reports/   # write the markdown reports to disk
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

## Status

MVP. The agent is deterministic by design so the forensics are provable; the next
step is swapping the journalled claim extractor for an LLM-backed one and wrapping
a real agent framework (MCP, LangChain, OpenAI SDK) with the same runtime.
