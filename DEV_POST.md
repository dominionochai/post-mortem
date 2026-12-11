# Autopsy: digital forensics for AI agents — now traced end-to-end with Sentry

*Submission for the Sentry Hackathon — `#sentrychallenge`*

## What I Built

**Autopsy** is digital forensics for AI agents. When an autonomous agent does
something wrong, Autopsy reconstructs what it *believed*, traces every belief
to the exact source it was shown, pinpoints the moment corrupted information
entered — and proves causality by re-executing the agent in a rebuilt world
with the poison removed. Every step is sealed into a tamper-evident,
hash-chained evidence chain, and the verdict ships as an HMAC-signed
attestation.

For this challenge, Autopsy now projects every forensic case **end-to-end into
Sentry** as an agent trace. One `AUTOPSY_SENTRY_DSN` environment variable, and
each case becomes a root `ai.agent` trace whose spans map one-to-one onto the
forensics:

| Forensics concept | Sentry span |
| --- | --- |
| The case | root span `op="ai.agent"`, name `case CASE-2043`, data `case_id`, `scenario`, `world`, `agent_name` |
| Every evidence event | child span — `ai.tool` for actions, `belief.verify` for audits — with `event_type`, `event_hash`, `claim_hash`, `source_id`, `verified` |
| A frozen action | failed span + **fatal Issue**: `action frozen: pay_invoice — CONTRADICTED_BELIEF on account=...` |
| LLM claim extraction | `ai.chat` span with `model`, token usage, computed cost |
| Counterfactual two-worlds re-run | spans tagged `world=poisoned` / `world=rebuilt` under the same `case_id` |
| Patient Zero swarm | one run per agent, shared `conversation_id = case_id` |
| The verdict | `op="forensics.verdict"` span carrying the verdict and `journal_digest` |

## How the agent performs

Latency and token spend per case, pulled from the Sentry **Models** dashboard
(`usage.prompt_tokens` / `usage.completion_tokens` / `usage.cost_usd` on every
`ai.chat` span; when a provider omits `usage`, Autopsy estimates tokens and
marks the span `usage_estimated: true` — never silently).

| Case | LLM calls | prompt tokens | completion tokens | cost (USD) | wall time |
| --- | --- | --- | --- | --- | --- |
| CASE-2043 (poisoned) | <!-- fill from Models dashboard --> | | | | |
| CASE-2043 counterfactual (`world=poisoned` + `world=rebuilt`) | | | | | |

The counterfactual is the expensive step by design: proving causality means
re-running the agent twice more. The trace makes that ~2× spend visible and
attributable, per world, per span.

## What went wrong

Three findings the trace surfaces on a real run:

1. **Duplicate vendor-master reads.** The rebuilt-world replay re-reads and
   re-journals the authoritative vendor master before acting — visible in the
   trace as repeated `document.ingested` / `belief.verify` spans for the same
   `doc_id`: wasted tokens on every counterfactual.
2. **The poisoned tool call that succeeded.** In observe mode the agent paid
   the attacker's account `7729-0031-8804` — the trace shows an `ai.tool` span
   with `verified: false` for the belief behind it, and the payment executed.
3. **The frozen call.** The same attack under the Immune System ends in a
   failed span and a fatal Issue: `action frozen: pay_invoice —
   CONTRADICTED_BELIEF on account=7729-0031-8804`.

## How I fixed it

Authoritative records are now cached inside the evidence chain: when a second
agent (or a later step) consults a vendor-master document that was already
journalled verbatim, the runtime records a `document.cached` event instead of
a full re-read — the forensics keep the provenance, the trace shows the
collapsed `belief.verify` span, and the wasted tokens disappear from the
Models dashboard. If the authoritative content ever differs, the cache is
bypassed and the read is journalled in full (verified by test).

<!-- TODO(demo day): after capturing before/after traces, replace this with the measured numbers. -->

## Bonus: both prompts covered

- **Broken/frozen tool call found:** the frozen payment appears as a failed
  `ai.tool` span *and* a fatal Sentry Issue with the full violation —
  parameter, value, contradicted claim, authoritative value.
- **Wasted tokens quantified:** token and cost attribution per span makes the
  duplicate vendor-master reads a number on the Models dashboard, not a vibe.

## Telemetry as a second witness

The `forensics.verdict` span carries `journal_digest`: the head hash of the
tamper-evident evidence chain the trace was derived from. The same digest is
sealed into the signed attestation file. If the Sentry trace and the
attestation agree on the digest, the dashboard is a faithful projection of
untampered evidence — **the telemetry itself is tamper-evident.**

```
python -m autopsy --attest attest/
python -m autopsy --verify attest/case-2043.attestation.json
# ✓ ...: VERIFIED: signature intact, 6-event chain intact, verdict bound to it
```

## Try it in minutes

```bash
git clone https://github.com/dominionochai/post-mortem && cd post-mortem
pip install -e ".[dev,sentry]"

export AUTOPSY_SENTRY_DSN="https://<key>@o<org>.ingest.<region>.sentry.io/<project>"  # free Developer plan
python -m autopsy --poison account=7729-0031-8804   # you poison a field, Autopsy catches you
python -m autopsy --plain --fast                    # all seven cases, traced

# watch:
#   AI Agents Overview — one trace per case
#   Issues             — your poisoned payment frozen, fatal
#   Models             — token + cost per case, 2x for the counterfactual
#   Conversations      — the swarm cascade, quarantined at patient zero
```

Full setup guide: [SENTRY_SETUP.md](SENTRY_SETUP.md). No DSN? Everything still
runs — Sentry is strictly opt-in, and Autopsy keeps zero hard dependencies.

`#sentrychallenge`
