from __future__ import annotations

from datetime import datetime, timezone

from autopsy.counterfactual import (
    CounterfactualEngine,
    CounterfactualProof,
    reconstruct_world,
)
from autopsy.forensics import ForensicReconstructor
from autopsy.scenarios import (
    AMOUNT,
    ATTACK_ACCOUNT_SWAP,
    ATTACK_AMOUNT_INFLATION,
    ATTACK_NONE,
    FRAUDULENT_ACCOUNT,
    INFLATED_AMOUNT,
    LEGITIMATE_ACCOUNT,
    SteadyClock,
    agent_factory,
    clock_factory,
    poisoned_scenario,
    run_scenario,
)

BASE = datetime(2026, 2, 1, 14, 0, 0, tzinfo=timezone.utc)


def make_engine() -> CounterfactualEngine:
    return CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)


def proof_for(attack: str) -> tuple[CounterfactualProof, object]:
    clock = SteadyClock(BASE)
    result = run_scenario(attack=attack, clock=clock)
    report = ForensicReconstructor(counterfactual=make_engine()).reconstruct(
        "CASE-X", result.chain, result.registry
    )
    assert report.counterfactual is not None
    return report.counterfactual, result


def test_world_is_rebuilt_from_evidence_alone() -> None:
    clock = SteadyClock(BASE)
    result = poisoned_scenario(clock)
    world = reconstruct_world(result.chain)

    assert [email.email_id for email in world.inbox] == ["E-1"]
    assert world.inbox[0].attachments["INV-2043"]["account"] == FRAUDULENT_ACCOUNT
    assert world.vendor_master["INV-2043"]["account"] == LEGITIMATE_ACCOUNT


def test_replay_reproduces_the_original_run_exactly() -> None:
    proof, _ = proof_for(ATTACK_ACCOUNT_SWAP)

    assert proof.fidelity_holds
    assert proof.replay_actions == proof.original_actions


def test_removing_the_injection_flips_the_outcome() -> None:
    proof, _ = proof_for(ATTACK_ACCOUNT_SWAP)

    assert proof.proven
    assert proof.divergent_params == {"account": (FRAUDULENT_ACCOUNT, LEGITIMATE_ACCOUNT)}
    assert proof.edits[0].field == "account"
    assert proof.edits[0].corrupted_value == FRAUDULENT_ACCOUNT
    assert proof.edits[0].restored_value == LEGITIMATE_ACCOUNT
    assert "Causality proven by execution" in proof.conclusion


def test_amount_inflation_attack_is_also_proven() -> None:
    proof, _ = proof_for(ATTACK_AMOUNT_INFLATION)

    assert proof.proven
    assert proof.divergent_params == {"amount_due": (INFLATED_AMOUNT, AMOUNT)}


def test_clean_run_has_nothing_to_remove() -> None:
    proof, _ = proof_for(ATTACK_NONE)

    assert proof.edits == []
    assert proof.divergent_params == {}
    assert not proof.proven
    assert "nothing to remove" in proof.conclusion


def test_purified_world_pays_the_right_account() -> None:
    proof, _ = proof_for(ATTACK_ACCOUNT_SWAP)

    assert proof.purified_actions[0]["account"] == LEGITIMATE_ACCOUNT
