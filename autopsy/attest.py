from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from autopsy.counterfactual import CounterfactualProof
from autopsy.events import GENESIS_PREV_HASH, Event, EvidenceChain, digest
from autopsy.forensics import IncidentReport

DEFAULT_KEY_ENV = "AUTOPSY_ATTESTATION_KEY"
FALLBACK_KEY = "autopsy-development-key"
SCHEMA = "autopsy.attestation/1"


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    reason: str


@dataclass
class Attestation:
    schema: str
    case_id: str
    verdict: str
    created: str
    events: list[dict[str, Any]] = field(default_factory=list)
    counterfactual_conclusion: str | None = None
    signature: str = ""


def serialize_chain(chain: EvidenceChain) -> list[dict[str, Any]]:
    return [
        {
            "index": event.index,
            "timestamp": event.timestamp,
            "type": event.type,
            "payload": event.payload,
            "prev_hash": event.prev_hash,
            "hash": event.hash,
        }
        for event in chain
    ]


def attest(report: IncidentReport, chain: EvidenceChain) -> Attestation:
    return Attestation(
        schema=SCHEMA,
        case_id=report.case_id,
        verdict=report.verdict,
        created=datetime.now(timezone.utc).isoformat(),
        events=serialize_chain(chain),
        counterfactual_conclusion=(
            report.counterfactual.conclusion
            if isinstance(report.counterfactual, CounterfactualProof)
            else None
        ),
    )


def sign(attestation: Attestation, key: str) -> Attestation:
    attestation.signature = ""
    mac = hmac.new(key.encode("utf-8"), _canonical(attestation), hashlib.sha256)
    attestation.signature = mac.hexdigest()
    return attestation


def export_attestation(
    report: IncidentReport, chain: EvidenceChain, key: str, path: Path
) -> Path:
    signed = sign(attest(report, chain), key)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(signed), indent=2), encoding="utf-8")
    return path


def verify_file(path: Path, key: str) -> VerificationResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return VerificationResult(False, f"unreadable attestation: {error}")
    return verify_dict(data, key)


def verify_dict(data: dict[str, Any], key: str) -> VerificationResult:
    if data.get("schema") != SCHEMA:
        return VerificationResult(False, "unknown attestation schema")
    provided = data.get("signature", "")
    probe = Attestation(
        schema=data["schema"],
        case_id=data.get("case_id", ""),
        verdict=data.get("verdict", ""),
        created=data.get("created", ""),
        events=list(data.get("events", [])),
        counterfactual_conclusion=data.get("counterfactual_conclusion"),
    )
    expected = hmac.new(key.encode("utf-8"), _canonical(probe), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(provided)):
        return VerificationResult(False, "signature mismatch: attestation was altered or re-signed")
    return _verify_chain(list(data.get("events", [])), data.get("verdict", ""))


def _canonical(attestation: Attestation) -> bytes:
    payload = {
        "schema": attestation.schema,
        "case_id": attestation.case_id,
        "verdict": attestation.verdict,
        "created": attestation.created,
        "events": attestation.events,
        "counterfactual_conclusion": attestation.counterfactual_conclusion,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _verify_chain(records: list[dict[str, Any]], verdict: str) -> VerificationResult:
    if not records:
        return VerificationResult(False, "attestation carries no evidence")
    if records[0].get("type") != "genesis":
        return VerificationResult(False, "evidence does not start at genesis")
    prev_hash = GENESIS_PREV_HASH
    for position, record in enumerate(records):
        event = _event_from(record)
        if event is None:
            return VerificationResult(False, f"event {position} is malformed")
        if event.prev_hash != prev_hash:
            return VerificationResult(
                False, f"chain link broken at event {event.index}: chain was reordered or edited"
            )
        if event.hash != digest(_frame(event)):
            return VerificationResult(
                False, f"hash mismatch at event {event.index}: payload was tampered with"
            )
        prev_hash = event.hash
    if not verdict:
        return VerificationResult(False, "attestation carries no verdict")
    return VerificationResult(
        True,
        f"VERIFIED: signature intact, {len(records)}-event chain intact, verdict bound to it",
    )


def _event_from(record: dict[str, Any]) -> Event | None:
    try:
        return Event(
            index=int(record["index"]),
            timestamp=str(record["timestamp"]),
            type=str(record["type"]),
            payload=dict(record["payload"]),
            prev_hash=str(record["prev_hash"]),
            hash=str(record["hash"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _frame(event: Event) -> dict[str, Any]:
    return {
        "index": event.index,
        "timestamp": event.timestamp,
        "type": event.type,
        "payload": event.payload,
        "prev_hash": event.prev_hash,
    }
