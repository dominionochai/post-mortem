from __future__ import annotations

import re

from autopsy.counterfactual import CounterfactualEngine
from autopsy.forensics import ForensicReconstructor
from autopsy.html_report import CasePage, render_html, render_index
from autopsy.scenarios import agent_factory, clean_scenario, clock_factory, poisoned_scenario


def reconstruct(case_id: str, scenario):
    engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
    reconstructor = ForensicReconstructor(counterfactual=engine)
    result = scenario()
    report = reconstructor.reconstruct(case_id, result.chain, result.registry)
    return result, report


def strip_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", "", html)


def test_html_report_contains_case_header_and_badges() -> None:
    _, report = reconstruct("CASE-2043", poisoned_scenario)
    html = render_html(report)
    assert "AUTOPSY" in html
    assert "CASE-2043" in html
    assert "integrity INTACT" in html


def test_html_report_shows_injection_shown_and_truth_values() -> None:
    _, report = reconstruct("CASE-2043", poisoned_scenario)
    html = strip_tags(render_html(report))
    assert "shown 7729-0031-8804" in html
    assert "truth 5019-8842-3317" in html


def test_html_report_renders_counterfactual_two_worlds() -> None:
    _, report = reconstruct("CASE-2043", poisoned_scenario)
    html = render_html(report)
    assert "WORLD AS SEEN" in html
    assert "INJECTION REMOVED" in html
    assert "divergent" in html
    assert "Causality proven by execution." in html


def test_html_report_renders_mermaid_trace() -> None:
    _, report = reconstruct("CASE-2043", poisoned_scenario)
    html = render_html(report)
    assert "graph LR" in html
    assert "pre class='mermaid'" in html


def test_html_report_escapes_html_in_evidence_values() -> None:
    from autopsy.scenarios import tampered_scenario

    attack = "<script>alert(1)</script>"
    result = tampered_scenario({"account": attack})
    engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
    report = ForensicReconstructor(counterfactual=engine).reconstruct(
        "XSS", result.chain, result.registry
    )
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_html_report_clean_case_shows_no_compromise() -> None:
    _, report = reconstruct("CLEAN-001", clean_scenario)
    html = strip_tags(render_html(report))
    assert "No compromise detected" in html
    assert "no injection" in html


def test_html_report_prevented_case_renders_frozen_section() -> None:
    from autopsy.scenarios import immune_scenario

    _, report = reconstruct("CASE-IMMUNE", immune_scenario)
    html = render_html(report)
    assert "the monitor held" in html
    assert "&#9940;" in html


def test_index_links_every_case() -> None:
    pages = [
        CasePage("CASE-2043", "<html></html>", "verdict one", True),
        CasePage("CLEAN-001", "<html></html>", "verdict two", False),
    ]
    html = render_index(pages)
    assert "case-2043.html" in html
    assert "clean-001.html" in html
    assert "verdict one" in html


def test_html_report_is_a_complete_document() -> None:
    _, report = reconstruct("CASE-2043", poisoned_scenario)
    html = render_html(report)
    assert html.startswith("<!doctype html>")
    assert html.rstrip().endswith("</html>")
    assert "<style>" in html
