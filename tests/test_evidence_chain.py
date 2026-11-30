from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest

from autopsy.events import EvidenceChain, IntegrityReport
from autopsy.scenarios import SteadyClock


def make_chain() -> EvidenceChain:
    return EvidenceChain(clock=SteadyClock(datetime(2026, 2, 1, 9, 0, 0, tzinfo=timezone.utc)))


def test_chain_hashes_link_sequentially() -> None:
    chain = make_chain()
    first = chain.append("a", {"n": 1})
    second = chain.append("b", {"n": 2})

    assert first.prev_hash == chain[0].hash
    assert second.prev_hash == first.hash
    assert second.index == first.index + 1


def test_integrity_passes_on_untouched_chain() -> None:
    chain = make_chain()
    chain.append("a", {"n": 1})
    chain.append("b", {"n": 2})

    assert chain.integrity() == IntegrityReport(valid=True, events_checked=3)


def test_payload_tampering_is_located() -> None:
    chain = make_chain()
    chain.append("a", {"n": 1})
    tampered_index = chain[1].index
    chain.append("b", {"n": 2})

    chain._events[1] = replace(chain._events[1], payload={"n": 999})

    report = chain.integrity()
    assert report.valid is False
    assert report.first_broken_index == tampered_index
    assert report.reason == "hash mismatch"


def test_timestamps_are_monotonic_even_with_a_backwards_clock() -> None:
    moments = [
        datetime(2026, 2, 1, 9, 0, 0, tzinfo=timezone.utc),
        datetime(2026, 2, 1, 9, 0, 5, tzinfo=timezone.utc),
        datetime(2026, 2, 1, 9, 0, 2, tzinfo=timezone.utc),
    ]
    chain = EvidenceChain(clock=lambda: moments.pop(0))
    chain.append("a")
    chain.append("b")

    stamps = [event.timestamp for event in chain]
    assert stamps == sorted(stamps)


def test_payload_is_copied_not_aliased() -> None:
    chain = make_chain()
    payload = {"n": 1}
    chain.append("a", payload)
    payload["n"] = 2

    assert chain[1].payload == {"n": 1}


@pytest.mark.parametrize("event_type", ["", "x" * 300])
def test_append_accepts_arbitrary_event_types(event_type: str) -> None:
    chain = make_chain()
    event = chain.append(event_type)

    assert event.type == event_type
    assert chain.integrity().valid
