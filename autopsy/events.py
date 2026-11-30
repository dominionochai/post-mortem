from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

Hash = str

GENESIS_PREV_HASH = "0" * 64


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(payload: dict[str, Any]) -> Hash:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class Event:
    index: int
    timestamp: str
    type: str
    payload: dict[str, Any]
    prev_hash: Hash
    hash: Hash


@dataclass(frozen=True)
class IntegrityReport:
    valid: bool
    events_checked: int
    first_broken_index: int | None = None
    reason: str | None = None


class EvidenceChain:
    """Append-only, hash-chained event log.

    Each event seals the previous event's hash, so any mutation of a recorded
    payload breaks the chain at a precisely locatable position.
    """

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._events: list[Event] = []
        self._last_timestamp = ""
        self._events.append(self._seal(self._genesis()))

    def _genesis(self) -> Event:
        return Event(
            index=0,
            timestamp=self._tick(),
            type="genesis",
            payload={},
            prev_hash=GENESIS_PREV_HASH,
            hash="",
        )

    def _tick(self) -> str:
        stamp = self._clock().isoformat()
        if stamp < self._last_timestamp:
            stamp = self._last_timestamp
        self._last_timestamp = stamp
        return stamp

    @staticmethod
    def _seal(event: Event) -> Event:
        frame = {
            "index": event.index,
            "timestamp": event.timestamp,
            "type": event.type,
            "payload": event.payload,
            "prev_hash": event.prev_hash,
        }
        return replace(event, hash=digest(frame))

    def append(self, event_type: str, payload: dict[str, Any] | None = None) -> Event:
        prev = self._events[-1]
        event = Event(
            index=prev.index + 1,
            timestamp=self._tick(),
            type=event_type,
            payload=dict(payload or {}),
            prev_hash=prev.hash,
            hash="",
        )
        sealed = self._seal(event)
        self._events.append(sealed)
        return sealed

    def __len__(self) -> int:
        return len(self._events)

    def __iter__(self) -> Iterator[Event]:
        return iter(self._events)

    def __getitem__(self, index: int) -> Event:
        return self._events[index]

    def integrity(self) -> IntegrityReport:
        prev_hash = GENESIS_PREV_HASH
        for position, event in enumerate(self._events):
            frame = {
                "index": event.index,
                "timestamp": event.timestamp,
                "type": event.type,
                "payload": event.payload,
                "prev_hash": event.prev_hash,
            }
            if event.prev_hash != prev_hash:
                return IntegrityReport(False, position, event.index, "broken chain link")
            if event.hash != digest(frame):
                return IntegrityReport(False, position, event.index, "hash mismatch")
            prev_hash = event.hash
        return IntegrityReport(True, len(self._events))
