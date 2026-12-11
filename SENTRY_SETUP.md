# Sentry setup for Autopsy

Autopsy ships every forensic case to [Sentry](https://sentry.io) as an
end-to-end agent trace. Sentry is optional: without a DSN nothing is
initialized and the package keeps zero hard dependencies.

## 1. Create a project (free)

1. Sign up for the free **Developer plan** (5k errors, 10M spans/month —
   far more than the demo needs).
2. Create a project, platform **Python**, and copy its DSN.

## 2. Point Autopsy at it

```bash
pip install -e ".[sentry]"
export AUTOPSY_SENTRY_DSN="https://<public-key>@o<org>.ingest.<region>.sentry.io/<project>"
python -m autopsy --poison account=7729-0031-8804
```

Autopsy initializes the SDK only when `AUTOPSY_SENTRY_DSN` is set, and
samples every trace (`traces_sample_rate=1.0`).

## 3. Where to look

| Dashboard | What you'll see |
| --- | --- |
| **AI Agents Overview** | one trace per case (`case CASE-2043`, `case LIVE`, ...), agent runs per swarm member |
| **Models** | token usage and computed cost per LLM extraction, `usage_estimated` flag when the provider omitted usage |
| **Tools** | `ai.tool` spans: `pay_invoice`, `send_memo`, `execute_transfer`; frozen calls marked failed |
| **Issues** | a fatal issue per frozen action: `action frozen: pay_invoice — CONTRADICTED_BELIEF on account=...` |
| **Conversations** | the Patient Zero swarm replayed end-to-end via the shared `conversation_id` |
| **Traces** | counterfactual two-worlds runs tagged `world=poisoned` / `world=rebuilt`, and the `forensics.verdict` span carrying `journal_digest` |

## 4. Telemetry as second witness

The `forensics.verdict` span carries `journal_digest` — the head hash of the
tamper-evident evidence chain that produced the trace. The same digest is
sealed into the signed attestation (`python -m autopsy --attest attest/`,
verified with `--verify`). If the dashboard and the attestation agree, the
trace is a faithful projection of untampered evidence.

## 5. CI

`.github/workflows/ci.yml` has a `sentry-demo` job that runs
`python -m autopsy --plain --fast --poison account=7729-0031-8804` against a
real project whenever the `AUTOPSY_SENTRY_DSN` repository secret is set.
