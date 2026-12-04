from __future__ import annotations

from datetime import datetime, timezone

from autopsy.forensics import ForensicReconstructor
from autopsy.scenarios import SteadyClock, clean_scenario, poisoned_scenario
from autopsy.taint import TaintHop, TaintTrace, render_mermaid, trace_taint

BASE = datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc)


def traces_for(poisoned: bool):
    clock = SteadyClock(BASE)
    result = poisoned_scenario(clock) if poisoned else clean_scenario(clock)
    report = ForensicReconstructor().reconstruct("CASE-1", result.chain, result.registry)
    return trace_taint(result.chain, report.injection_points)


def test_poisoned_value_is_traced_from_source_to_damage() -> None:
    traces = traces_for(poisoned=True)

    assert len(traces) == 1
    trace = traces[0]
    assert trace.field == "account"
    assert trace.injected_value == "7729-0031-8804"
    assert trace.origin == "email:E-1"
    assert [hop.stage for hop in trace.hops] == ["source", "belief", "action"]
    assert trace.hops[0].event_index < trace.hops[1].event_index < trace.hops[2].event_index
    assert "pay_invoice" in trace.hops[-1].label


def test_clean_run_has_no_contamination() -> None:
    assert traces_for(poisoned=False) == []


def test_mermaid_renders_the_flow() -> None:
    trace = traces_for(poisoned=True)[0]

    diagram = render_mermaid(trace)

    assert diagram.startswith("graph LR")
    assert diagram.count("-->") == 2
    assert "source" in diagram
    assert "belief" in diagram
    assert "action" in diagram


def test_mermaid_escapes_problematic_characters() -> None:
    trace = TaintTrace(
        doc_id="D-1",
        field="f",
        injected_value="v",
        origin="o",
        hops=[TaintHop(1, "source", 'said "stop [now]"')],
    )

    diagram = render_mermaid(trace)

    assert '"stop [now]"' not in diagram
    assert "'stop (now)'" in diagram
