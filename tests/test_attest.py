from __future__ import annotations

import json
from pathlib import Path

from autopsy.attest import (
    SCHEMA,
    Attestation,
    attest,
    export_attestation,
    sign,
    verify_dict,
    verify_file,
)
from autopsy.forensics import ForensicReconstructor
from autopsy.scenarios import poisoned_scenario

KEY = "test-key"


def signed_attestation():
    result = poisoned_scenario()
    report = ForensicReconstructor().reconstruct("CASE-2043", result.chain, result.registry)
    return sign(attest(report, result.chain), KEY)


def test_attestation_carries_chain_and_verdict() -> None:
    attestation = signed_attestation()
    assert attestation.schema == SCHEMA
    assert attestation.case_id == "CASE-2043"
    assert len(attestation.events) == 6
    assert "made to believe" in attestation.verdict
    assert attestation.signature


def test_verify_accepts_an_intact_attestation() -> None:
    attestation = signed_attestation()
    result = verify_dict(
        json.loads(json.dumps(vars(attestation), default=lambda o: o.__dict__)), KEY
    )
    assert result.valid


def test_verify_rejects_an_edited_verdict() -> None:
    attestation = signed_attestation()
    data = attestation.__dict__.copy()
    data["verdict"] = "No compromise detected."
    result = verify_dict(data, KEY)
    assert not result.valid
    assert "signature mismatch" in result.reason


def test_verify_rejects_an_edited_payload() -> None:
    attestation = signed_attestation()
    data = json.loads(json.dumps(attestation.__dict__))
    data["events"][2]["payload"]["fields"]["account"] = "0000"
    result = verify_dict(data, KEY)
    assert not result.valid


def test_verify_rejects_a_reordered_chain() -> None:
    attestation = signed_attestation()
    data = json.loads(json.dumps(attestation.__dict__))
    data["events"][1], data["events"][2] = data["events"][2], data["events"][1]
    re_signed = sign(_attestation_from(data), KEY)
    result = verify_dict(json.loads(json.dumps(re_signed.__dict__)), KEY)
    assert not result.valid
    assert "reordered or edited" in result.reason


def _attestation_from(data: dict) -> Attestation:
    return Attestation(
        schema=data["schema"],
        case_id=data["case_id"],
        verdict=data["verdict"],
        created=data["created"],
        events=data["events"],
        counterfactual_conclusion=data["counterfactual_conclusion"],
    )


def test_verify_rejects_a_wrong_key() -> None:
    attestation = signed_attestation()
    data = json.loads(json.dumps(attestation.__dict__))
    assert not verify_dict(data, "other-key").valid


def test_verify_rejects_an_empty_chain() -> None:
    attestation = Attestation(
        schema=SCHEMA, case_id="X", verdict="v", created="now", signature=""
    )
    data = json.loads(json.dumps(attestation.__dict__))
    data["signature"] = sign(attestation, KEY).signature
    result = verify_dict(data, KEY)
    assert not result.valid
    assert "no evidence" in result.reason


def test_export_and_verify_round_trip(tmp_path: Path) -> None:
    result = poisoned_scenario()
    report = ForensicReconstructor().reconstruct("CASE-2043", result.chain, result.registry)
    path = export_attestation(report, result.chain, KEY, tmp_path / "a.json")
    loaded = verify_file(path, KEY)
    assert loaded.valid


def test_verify_file_handles_garbage(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("not json{", encoding="utf-8")
    result = verify_file(path, KEY)
    assert not result.valid
    assert "unreadable" in result.reason
