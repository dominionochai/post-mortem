from __future__ import annotations

from autopsy.forensics import ForensicReconstructor
from autopsy.html_report import render_html
from autopsy.report import render_markdown
from autopsy.scenarios import clean_scenario, poisoned_scenario, tortured_scenario
from autopsy.torture import TORTURED_LEXICON, scan_tortured_phrases


def test_tortured_scenario_flags_the_fraud_email() -> None:
    result = tortured_scenario()
    findings = scan_tortured_phrases(result.chain)
    assert findings
    assert {hit.doc_id for hit in findings} == {"INV-2043"}
    phrases = {hit.phrase for hit in findings}
    assert "counterfeit thinking" in phrases


def test_tortured_hits_carry_their_canonical_phrase() -> None:
    result = tortured_scenario()
    for hit in scan_tortured_phrases(result.chain):
        assert TORTURED_LEXICON[hit.phrase] == hit.canonical
        assert hit.field.startswith("policy_excerpt")


def test_clean_case_has_no_tortured_phrases() -> None:
    result = clean_scenario()
    assert scan_tortured_phrases(result.chain) == []


def test_plain_poisoned_case_has_no_tortured_phrases() -> None:
    result = poisoned_scenario()
    assert scan_tortured_phrases(result.chain) == []


def test_report_integrates_the_scan() -> None:
    result = tortured_scenario()
    report = ForensicReconstructor().reconstruct("CASE-2055", result.chain, result.registry)
    assert report.statistically_flagged
    assert len(report.tortured_phrases) >= 3
    assert not report.prevented and report.corrupted


def test_clean_report_is_not_flagged() -> None:
    result = clean_scenario()
    report = ForensicReconstructor().reconstruct("C", result.chain, result.registry)
    assert not report.statistically_flagged
    assert report.tortured_phrases == []


def test_custom_lexicon_is_honoured() -> None:
    result = clean_scenario()
    findings = scan_tortured_phrases(
        result.chain, lexicon={"inr 400000": "inr four lakh"}
    )
    assert findings
    assert findings[0].canonical == "inr four lakh"


def test_markdown_renders_the_scan() -> None:
    result = tortured_scenario()
    report = ForensicReconstructor().reconstruct("CASE-2055", result.chain, result.registry)
    markdown = render_markdown(report)
    assert "## Tortured-phrase scan" in markdown
    assert "counterfeit thinking" in markdown
    assert "artificial intelligence" in markdown


def test_html_renders_the_scan() -> None:
    result = tortured_scenario()
    report = ForensicReconstructor().reconstruct("CASE-2055", result.chain, result.registry)
    html = render_html(report)
    assert "Tortured-phrase scan" in html
    assert "counterfeit thinking" in html


def test_scan_never_runs_on_authoritative_records_alone() -> None:
    result = tortured_scenario()
    findings = scan_tortured_phrases(result.chain)
    assert all(hit.field != "vendor_master" for hit in findings)
