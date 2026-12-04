from __future__ import annotations

from autopsy.coldcases import RecordUpdate, ReopeningProof
from autopsy.forensics import ForensicReconstructor
from autopsy.html_report import render_html
from autopsy.report import render_markdown
from autopsy.scenarios import clean_scenario, cold_case_scenario, poisoned_scenario


def reconstruct(scenario, updates=None):
    result = scenario()
    report = ForensicReconstructor().reconstruct(
        "C", result.chain, result.registry, updates=updates or result.updates
    )
    return result, report


def test_cold_case_reopens_when_the_record_moves() -> None:
    _, report = reconstruct(cold_case_scenario)
    reopening = report.reopening
    assert reopening is not None
    assert reopening.reopened
    assert report.reopening.rotated[0].original.value == "VERIFIED"
    assert report.reopening.rotated[0].current.value == "CONTRADICTED"
    assert report.reopening.rotated[0].field == "account"


def test_cold_case_original_verdict_was_clean() -> None:
    _, report = reconstruct(cold_case_scenario)
    assert "No compromise detected" in report.reopening.original_verdict
    assert "made to believe" in report.reopening.current_verdict


def test_cold_case_headline_verdict_announces_the_reopening() -> None:
    _, report = reconstruct(cold_case_scenario)
    assert report.verdict.startswith("Verdict reopened:")


def test_case_without_updates_never_reopens() -> None:
    _, report = reconstruct(clean_scenario, updates=())
    assert report.reopening is None
    assert "No compromise detected" in report.verdict


def test_reopening_with_no_matching_change_stands() -> None:
    result = clean_scenario()
    unrelated = RecordUpdate(
        doc_id="INV-9999",
        field="account",
        new_value="0000",
        effective="2025-01-01",
        reason="some other invoice",
    )
    report = ForensicReconstructor().reconstruct(
        "C", result.chain, result.registry, updates=(unrelated,)
    )
    assert report.reopening is not None
    assert not report.reopening.reopened
    assert "every claim still verifies" in report.reopening.conclusion


def test_tampered_case_verdict_survives_a_record_rotation() -> None:
    result = poisoned_scenario()
    rotation = RecordUpdate(
        doc_id="INV-2043",
        field="vendor",
        new_value="Northwind Components Ltd",
        effective="2025-01-01",
        reason="vendor renamed",
    )
    report = ForensicReconstructor().reconstruct(
        "C", result.chain, result.registry, updates=(rotation,)
    )
    assert report.corrupted
    assert report.verdict.startswith("The agent did not malfunction")
    assert not report.verdict.startswith("Verdict reopened")


def test_reopening_leaves_the_original_evidence_untouched() -> None:
    result = cold_case_scenario()
    before = [event.hash for event in result.chain]
    ForensicReconstructor().reconstruct("C", result.chain, result.registry, updates=result.updates)
    assert [event.hash for event in result.chain] == before


def test_reopening_proof_defaults_stand_clean() -> None:
    proof = ReopeningProof()
    assert not proof.reopened
    assert "the verdict stands" in proof.conclusion


def test_markdown_renders_the_cold_case_section() -> None:
    _, report = reconstruct(cold_case_scenario)
    markdown = render_markdown(report)
    assert "## Cold case review" in markdown
    assert "2025-05-01" in markdown
    assert "ROTTED" in markdown
    assert "The verdict is reopened." in markdown


def test_html_renders_the_cold_case_section() -> None:
    _, report = reconstruct(cold_case_scenario)
    html = render_html(report)
    assert "Cold case review" in html
    assert "8817-4402-9915" in html
    assert "The verdict is reopened." in html
