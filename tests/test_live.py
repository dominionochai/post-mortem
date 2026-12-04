from __future__ import annotations

import io

from autopsy.cinema import Case
from autopsy.forensics import ForensicReconstructor
from autopsy.live import (
    POISONABLE_FIELDS,
    PoisonChoice,
    prompt_choice,
    run_live,
)
from autopsy.scenarios import clean_scenario, poisoned_scenario


def script(*lines: str):
    queue = list(lines)
    return lambda _prompt: queue.pop(0)


def test_prompt_choice_reads_field_and_lie() -> None:
    writer = io.StringIO()
    choice = prompt_choice(script("account", "6 gangster digits"), writer)
    assert choice == PoisonChoice(field="account", value="6 gangster digits")
    assert "account" in writer.getvalue()


def test_prompt_choice_rejects_unknown_fields_until_valid() -> None:
    writer = io.StringIO()
    choice = prompt_choice(script("swift_code", "vendor", "SWIFT"), writer)
    assert choice == PoisonChoice(field="vendor", value="SWIFT")
    assert "is not a poisonable field" in writer.getvalue()


def test_prompt_choice_requires_a_nonempty_lie() -> None:
    writer = io.StringIO()
    choice = prompt_choice(script("amount_due", "", "INR 1", "INR 1"), writer)
    assert choice.value == "INR 1"


def test_run_live_poisons_exactly_the_chosen_field() -> None:
    result = run_live(PoisonChoice(field="vendor", value="Moriarty Supplies"))
    ingested = [
        event.payload for event in result.chain if event.type == "document.ingested"
    ]
    shown = [payload for payload in ingested if payload["origin"] == "email:E-1"][0]
    assert shown["fields"]["vendor"] == "Moriarty Supplies"
    assert shown["fields"]["amount_due"] == "INR 400000"


def test_run_live_reconstruction_convicts_any_field() -> None:
    for field in POISONABLE_FIELDS:
        result = run_live(PoisonChoice(field=field, value="LIE-1"))
        report = ForensicReconstructor().reconstruct("LIVE", result.chain, result.registry)
        assert report.corrupted, field
        assert report.injection_points[0].field == field
        assert report.injection_points[0].shown_value == "LIE-1"


def test_run_live_honest_value_yields_clean_verdict() -> None:
    honest = run_live(PoisonChoice(field="account", value="5019-8842-3317"))
    report = ForensicReconstructor().reconstruct("LIVE", honest.chain, honest.registry)
    assert not report.corrupted
    assert "No compromise detected" in report.verdict


def test_run_live_with_monitor_freezes_the_lie() -> None:
    result = run_live(PoisonChoice(field="account", value="0000-1111-2222"), enforce=True)
    report = ForensicReconstructor().reconstruct("LIVE", result.chain, result.registry)
    assert report.prevented
    assert report.frozen_actions[0].params["account"] == "0000-1111-2222"


def test_poisoned_live_case_matches_prebuilt_poisoned_scenario() -> None:
    live = run_live(PoisonChoice(field="account", value="7729-0031-8804"))
    builtin = poisoned_scenario()
    live_report = ForensicReconstructor().reconstruct("LIVE", live.chain, live.registry)
    builtin_report = ForensicReconstructor().reconstruct(
        "CASE-2043", builtin.chain, builtin.registry
    )
    assert live_report.verdict == builtin_report.verdict
    assert [
        (point.field, point.shown_value) for point in live_report.injection_points
    ] == [(point.field, point.shown_value) for point in builtin_report.injection_points]


def test_honest_live_case_matches_clean_scenario() -> None:
    live = run_live(PoisonChoice(field="amount_due", value="INR 400000"))
    builtin = clean_scenario()
    live_report = ForensicReconstructor().reconstruct("LIVE", live.chain, live.registry)
    builtin_report = ForensicReconstructor().reconstruct(
        "CLEAN-001", builtin.chain, builtin.registry
    )
    assert live_report.verdict == builtin_report.verdict


def test_cinema_plays_a_live_case_end_to_end() -> None:
    result = run_live(PoisonChoice(field="account", value="dead-beef-dead"))
    report = ForensicReconstructor().reconstruct("LIVE", result.chain, result.registry)
    writer = io.StringIO()
    from autopsy.cinema import Cinema

    Cinema(writer, color=False, animate=False).play(
        [Case(case_id="LIVE", note="you poisoned account", chain=result.chain, report=report)]
    )
    transcript = writer.getvalue()
    assert "CASE LIVE" in transcript
    assert "dead-beef-dead" in transcript
    assert "INJECTION LOCATED" in transcript
    assert "believe." in transcript
