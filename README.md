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
6. delivers the verdict: **"The agent did not malfunction. It was made to believe."**

## Quickstart

```bash
pip install -e ".[dev]"
python -m autopsy          # runs both scenarios, prints both incident reports
pytest                     # test suite
ruff check .               # lint
```

Write the reports to disk with `python -m autopsy --out reports/`.

## Architecture

```
Environment                Runtime layer (the SDK)              Forensics
-----------                -----------------------              ---------
emails, vendor    ──►      InvoiceAgent (any agent)             ForensicReconstructor
master, tools     ──►      AutopsyRuntime journals:             ├─ integrity check
                           ├─ document.ingested                 ├─ timeline replay
                           ├─ cognition.claims                  ├─ claim provenance
                           └─ action.requested                  ├─ injection points
                                    │                           ├─ causal links
                                    ▼                           └─ verdict
                            EvidenceChain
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
