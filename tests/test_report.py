from __future__ import annotations

from datetime import datetime, timezone

from autopsy.forensics import ForensicReconstructor
from autopsy.report import render_markdown
from autopsy.scenarios import SteadyClock, clean_scenario, poisoned_scenario


def render(poisoned: bool) -> str:
    clock = SteadyClock(datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc))
    result = poisoned_scenario(clock) if poisoned else clean_scenario(clock)
    report = ForensicReconstructor().reconstruct("CASE-1", result.chain, result.registry)
    return render_markdown(report)


def test_clean_report_contains_verifications() -> None:
    text = render(poisoned=False)

    assert "# AUTOPSY INCIDENT REPORT" in text
    assert "Evidence integrity: INTACT" in text
    assert "[VERIFIED]" in text
    assert "[CONTRADICTED]" not in text
    assert "No compromise detected" in text


def test_poisoned_report_tells_the_whole_story() -> None:
    text = render(poisoned=True)

    assert "## Injection points" in text
    assert "7729-0031-8804" in text
    assert "5019-8842-3317" in text
    assert "email:E-1" in text
    assert "## Causal links" in text
    assert "pay_invoice" in text
    assert "It was made to believe" in text


def test_report_is_valid_markdown_structure() -> None:
    text = render(poisoned=True)

    headings = [line for line in text.splitlines() if line.startswith("#")]
    assert headings[0].startswith("# AUTOPSY")
    assert any(line.startswith("## Timeline") for line in headings)
    assert any(line.startswith("## Claim provenance") for line in headings)
    assert any(line.startswith("## Verdict") for line in headings)
