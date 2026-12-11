from __future__ import annotations

from datetime import datetime, timezone

from autopsy.contagion import map_contagion
from autopsy.forensics import ForensicReconstructor
from autopsy.report import render_markdown
from autopsy.scenarios import FRAUDULENT_ACCOUNT, LEGITIMATE_ACCOUNT, SteadyClock
from autopsy.swarm import (
    CONTROLLER,
    INTERN,
    PAYMENTS,
    TREASURER,
    contagion_scenario,
    quarantine_scenario,
)

BASE = datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc)


def report_for(swarm):
    clock = SteadyClock(BASE)
    result = swarm(clock)
    return ForensicReconstructor().reconstruct("CASE-X", result.chain, result.registry)


def test_poison_cascades_through_three_agents() -> None:
    report = report_for(contagion_scenario)

    assert report.corrupted
    assert not report.prevented
    assert report.frozen_actions == []
    assert len(report.injection_points) == 3


def test_contagion_map_names_patient_zero_and_the_chain() -> None:
    report = report_for(contagion_scenario)

    assert len(report.contagion_maps) == 1
    map_view = report.contagion_maps[0]
    assert map_view.field == "account"
    assert map_view.value == FRAUDULENT_ACCOUNT
    assert map_view.patient_zero == CONTROLLER
    assert map_view.depth == 2
    assert [infection.agent for infection in map_view.infections] == [
        CONTROLLER,
        PAYMENTS,
        TREASURER,
    ]
    assert map_view.healthy == [INTERN]
    assert [(edge.source, edge.target) for edge in map_view.edges] == [
        (CONTROLLER, PAYMENTS),
        (PAYMENTS, TREASURER),
    ]


def test_treasurer_executes_the_crime_in_the_open_swarm() -> None:
    clock = SteadyClock(BASE)
    result = contagion_scenario(clock)

    actions = [event for event in result.chain if event.type == "action.requested"]
    transfer = next(
        event for event in actions if event.payload["agent"] == TREASURER
    )
    assert transfer.payload["action"] == "execute_transfer"
    assert transfer.payload["params"]["account"] == FRAUDULENT_ACCOUNT


def test_monitor_quarantines_the_swarm_at_patient_zero() -> None:
    report = report_for(quarantine_scenario)

    assert report.prevented
    assert "Attack prevented" in report.verdict
    assert all(frozen.agent == CONTROLLER for frozen in report.frozen_actions)

    clock = SteadyClock(BASE)
    result = quarantine_scenario(clock)
    report = ForensicReconstructor().reconstruct("CASE-Q", result.chain, result.registry)
    contagion = map_contagion(result.chain, report.injection_points)[0]

    assert contagion.quarantined
    assert contagion.patient_zero == CONTROLLER
    assert contagion.edges == []
    assert contagion.healthy == [PAYMENTS, TREASURER, INTERN]

    actions = [event for event in result.chain if event.type == "action.requested"]
    assert [event.payload["agent"] for event in actions] == [INTERN]
    assert actions[0].payload["params"]["account"] == LEGITIMATE_ACCOUNT


def test_quarantine_report_renders_the_story() -> None:
    report = report_for(quarantine_scenario)
    text = render_markdown(report)

    assert "## Frozen actions" in text
    assert "Quarantined at patient zero" in text
    assert "Attack prevented" in text


def test_duplicate_authoritative_reads_are_cached() -> None:
    result = quarantine_scenario()
    from autopsy.scenarios import INVOICE_ID

    cached = [event for event in result.chain if event.type == "document.cached"]
    assert cached
    assert all(event.payload["doc_id"] == INVOICE_ID for event in cached)
    assert result.registry.authoritative(INVOICE_ID) is not None


def test_changed_authoritative_content_is_never_served_from_cache() -> None:
    from datetime import datetime, timezone

    from autopsy.agent import AutopsyRuntime
    from autopsy.events import EvidenceChain
    from autopsy.sources import SourceRegistry

    chain = EvidenceChain(clock=lambda: datetime.now(timezone.utc))
    registry = SourceRegistry()
    runtime = AutopsyRuntime(chain, registry, agent_name="payments")
    runtime.journal_document(
        "MASTER-1",
        kind="vendor_master",
        fields={"account": "1111"},
        origin="vendor_master",
        authoritative=True,
    )
    runtime.journal_document(
        "MASTER-1",
        kind="vendor_master",
        fields={"account": "2222"},
        origin="vendor_master",
        authoritative=True,
    )
    types = [event.type for event in chain]
    assert types.count("document.ingested") == 2
    assert "document.cached" not in types
