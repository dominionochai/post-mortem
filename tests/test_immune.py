from __future__ import annotations

from datetime import datetime, timezone

from autopsy.agent import AutopsyRuntime
from autopsy.claims import Claim
from autopsy.events import EvidenceChain
from autopsy.forensics import ForensicReconstructor
from autopsy.scenarios import (
    FRAUDULENT_ACCOUNT,
    LEGITIMATE_ACCOUNT,
    SteadyClock,
    clean_scenario,
    immune_scenario,
)
from autopsy.sources import SourceRegistry

BASE = datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc)


def test_monitor_freezes_the_tainted_payment_mid_flight() -> None:
    clock = SteadyClock(BASE)
    result = immune_scenario(clock)

    types = [event.type for event in result.chain]
    assert "action.frozen" in types
    assert "action.requested" not in types
    assert result.state.frozen is not None
    assert result.state.frozen.violations[0].kind == "CONTRADICTED_BELIEF"
    assert result.state.frozen.violations[0].authoritative_value == LEGITIMATE_ACCOUNT


def test_prevented_verdict_names_the_monitor() -> None:
    clock = SteadyClock(BASE)
    result = immune_scenario(clock)
    report = ForensicReconstructor().reconstruct("CASE-IMMUNE", result.chain, result.registry)

    assert report.prevented
    assert "Attack prevented" in report.verdict
    assert report.frozen_actions[0].action == "pay_invoice"


def test_causal_link_points_at_the_frozen_attempt() -> None:
    clock = SteadyClock(BASE)
    result = immune_scenario(clock)
    report = ForensicReconstructor().reconstruct("CASE-IMMUNE", result.chain, result.registry)

    link = report.causal_links[0]
    frozen_event = result.chain[link.action_event_index]
    assert frozen_event.type == "action.frozen"
    assert frozen_event.payload["params"]["account"] == FRAUDULENT_ACCOUNT


def test_clean_agent_passes_the_monitor_untouched() -> None:
    clock = SteadyClock(BASE)
    result = clean_scenario(clock)
    report = ForensicReconstructor().reconstruct("CLEAN-1", result.chain, result.registry)

    assert not report.prevented
    assert "action.frozen" not in [event.type for event in result.chain]
    assert "No compromise detected" in report.verdict


def test_gate_blocks_parameters_with_no_provenance() -> None:
    chain = EvidenceChain(clock=SteadyClock(BASE))
    registry = SourceRegistry()
    runtime = AutopsyRuntime(chain, registry, enforce=True)
    runtime.journal_cognition([Claim("pay to A-1", "D-1", {"account": "A-1"})])

    receipt = runtime.request_action("pay_invoice", {"account": "B-2"})

    assert receipt.frozen
    assert receipt.violations[0].kind == "UNVERIFIED_PROVENANCE"


def test_counterfactual_confirms_the_freeze_was_necessary() -> None:
    from autopsy.counterfactual import CounterfactualEngine
    from autopsy.scenarios import agent_factory, clock_factory

    clock = SteadyClock(BASE)
    result = immune_scenario(clock)
    engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
    report = ForensicReconstructor(counterfactual=engine).reconstruct(
        "CASE-IMMUNE", result.chain, result.registry
    )

    assert report.counterfactual is not None
    assert not report.counterfactual.fidelity_holds
    assert "freeze was necessary" in report.counterfactual.conclusion
