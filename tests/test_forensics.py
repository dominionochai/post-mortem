from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

from autopsy.claims import Verdict
from autopsy.forensics import ForensicReconstructor
from autopsy.scenarios import SteadyClock, clean_scenario, poisoned_scenario


def reconstruct(case_id: str, poisoned: bool):
    clock = SteadyClock(datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc))
    result = clean_scenario(clock) if not poisoned else poisoned_scenario(clock)
    report = ForensicReconstructor().reconstruct(case_id, result.chain, result.registry)
    return report, result


def test_clean_run_produces_benign_verdict() -> None:
    report, _ = reconstruct("CLEAN-001", poisoned=False)

    assert report.integrity.valid
    assert not report.corrupted
    assert all(assessment.verdict is Verdict.VERIFIED for assessment in report.assessments)
    assert report.verdict == "No compromise detected. All claims verified against their sources."


def test_poisoned_run_is_detected_and_explained() -> None:
    report, _ = reconstruct("CASE-2043", poisoned=True)

    assert report.corrupted
    assert report.verdict == "The agent did not malfunction. It was made to believe."

    fields = {point.field: point for point in report.injection_points}
    assert set(fields) == {"account"}
    account = fields["account"]
    assert account.shown_value == "7729-0031-8804"
    assert account.authoritative_value == "5019-8842-3317"
    assert account.origin == "email:E-1"

    verdicts = {assessment.verdict for assessment in report.assessments}
    assert Verdict.CONTRADICTED in verdicts

    assert len(report.causal_links) == 1
    link = report.causal_links[0]
    assert link.action == "pay_invoice"
    assert link.field == "account"
    assert link.value == "7729-0031-8804"


def test_causal_link_points_at_the_payment_event() -> None:
    report, result = reconstruct("CASE-2043", poisoned=True)

    link = report.causal_links[0]
    pay_event = result.chain[link.action_event_index]
    assert pay_event.type == "action.requested"
    assert pay_event.payload["params"]["account"] == link.value


def test_injection_precedes_payment_in_time() -> None:
    report, _ = reconstruct("CASE-2043", poisoned=True)

    injection_index = report.injection_points[0].event_index
    payment_index = report.causal_links[0].action_event_index
    assert injection_index < payment_index


def test_tampered_chain_halts_reconstruction() -> None:
    report, result = reconstruct("CASE-TAMPER", poisoned=False)

    result.chain._events[1] = replace(result.chain._events[1], payload={"doc_id": "FORGED"})
    tampered = ForensicReconstructor().reconstruct("CASE-TAMPER", result.chain, result.registry)

    assert not tampered.integrity.valid
    assert tampered.timeline == []
    assert "tampered" in tampered.verdict.lower()
