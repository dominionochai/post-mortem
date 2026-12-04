from __future__ import annotations

from datetime import datetime, timezone

from autopsy.events import Event
from autopsy.scenarios import (
    AMOUNT,
    FRAUDULENT_ACCOUNT,
    LEGITIMATE_ACCOUNT,
    SteadyClock,
    clean_scenario,
    poisoned_scenario,
)


def run(poisoned: bool):
    clock = SteadyClock(datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc))
    return poisoned_scenario(clock) if poisoned else clean_scenario(clock)


def expected_event_types() -> list[str]:
    return [
        "genesis",
        "agent.started",
        "document.ingested",
        "document.ingested",
        "cognition.claims",
        "action.requested",
    ]


def test_agent_follows_sense_think_act_cycle() -> None:
    result = run(poisoned=False)

    types = [event.type for event in result.chain]
    assert types == expected_event_types()
    assert result.state.payment is not None
    assert result.state.payment["account"] == LEGITIMATE_ACCOUNT


def test_agent_believes_what_it_was_shown() -> None:
    result = run(poisoned=True)

    assert result.state.payment is not None
    assert result.state.payment["account"] == FRAUDULENT_ACCOUNT


def test_every_event_seals_the_previous_one() -> None:
    result = run(poisoned=True)

    events: list[Event] = list(result.chain)
    for previous, current in zip(events, events[1:], strict=False):
        assert current.prev_hash == previous.hash


def test_ingested_documents_carry_fingerprints() -> None:
    result = run(poisoned=False)

    ingested = [event for event in result.chain if event.type == "document.ingested"]
    assert all(event.payload["fingerprint"] for event in ingested)
    assert {event.payload["fields"]["amount_due"] for event in ingested} == {AMOUNT}
