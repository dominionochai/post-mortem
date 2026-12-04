from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from autopsy.claims import Assessment, ClaimExtractor, JournalledClaimExtractor, Verdict
from autopsy.events import EvidenceChain
from autopsy.sources import SourceRegistry
from autopsy.verifier import ClaimVerifier

CLEAN_VERDICT = "No compromise detected. All claims verified against their sources."
CORRUPTED_VERDICT = "The agent did not malfunction. It was made to believe."


@dataclass(frozen=True)
class RecordUpdate:
    """A change to an authoritative record that post-dates a closed case."""

    doc_id: str
    field: str
    new_value: str
    effective: str
    reason: str


@dataclass(frozen=True)
class RotatedClaim:
    statement: str
    source_id: str
    field: str
    original: Verdict
    current: Verdict
    cited_value: str | None = None
    current_authoritative: str | None = None


@dataclass
class ReopeningProof:
    updates: list[RecordUpdate] = field(default_factory=list)
    rotated: list[RotatedClaim] = field(default_factory=list)
    original_verdict: str = CLEAN_VERDICT
    current_verdict: str = CLEAN_VERDICT

    @property
    def reopened(self) -> bool:
        return bool(self.rotated)

    @property
    def conclusion(self) -> str:
        if not self.updates:
            return "No record updates supplied; the verdict stands."
        if not self.rotated:
            return (
                f"{len(self.updates)} record change(s) re-checked; every claim still "
                "verifies. The verdict stands."
            )
        fields = ", ".join(sorted({claim.field for claim in self.rotated}))
        return (
            f"The record changed under this case: '{fields}' no longer verifies. "
            f"{len(self.rotated)} belief(s) that were VERIFIED when the case closed "
            "are CONTRADICTED today. The verdict is reopened."
        )


class ColdCaseEngine:
    """Re-verifies a closed incident against the authoritative record as it
    stands today.

    The evidence chain never changes — what changed is the truth it was
    checked against. Claims that were VERIFIED at closure and are
    CONTRADICTED now are the rot: the case reopens.
    """

    def __init__(self, extractor: ClaimExtractor | None = None) -> None:
        self._extractor = extractor or JournalledClaimExtractor()

    def reopen(
        self,
        chain: EvidenceChain,
        registry: SourceRegistry,
        updates: Sequence[RecordUpdate],
    ) -> ReopeningProof:
        claims = self._extractor.extract(chain, registry)
        original = ClaimVerifier(registry)
        original_assessments = [original.verify(claim) for claim in claims]

        current_registry = _registry_with_updates(chain, updates)
        current = ClaimVerifier(current_registry)
        current_assessments = [current.verify(claim) for claim in claims]

        return ReopeningProof(
            updates=list(updates),
            rotated=_rotated_claims(original_assessments, current_assessments),
            original_verdict=_verdict_of(original_assessments),
            current_verdict=_verdict_of(current_assessments),
        )


def _registry_with_updates(
    chain: EvidenceChain, updates: Sequence[RecordUpdate]
) -> SourceRegistry:
    applied = {(update.doc_id, update.field): update for update in updates}
    registry = SourceRegistry()
    for event in chain:
        if event.type != "document.ingested":
            continue
        fields = dict(event.payload.get("fields", {}))
        doc_id = event.payload["doc_id"]
        for name in fields:
            update = applied.get((doc_id, name))
            if update is not None:
                fields[name] = update.new_value
        registry.register(
            doc_id,
            kind=event.payload["kind"],
            fields=fields,
            origin=event.payload["origin"],
            authoritative=bool(event.payload.get("authoritative")),
        )
    return registry


def _rotated_claims(
    original: list[Assessment], current: list[Assessment]
) -> list[RotatedClaim]:
    now = {assessment.claim.statement: assessment for assessment in current}
    rotated: list[RotatedClaim] = []
    for before in original:
        after = now.get(before.claim.statement)
        if after is None or after.verdict is before.verdict:
            continue
        rotated.append(
            RotatedClaim(
                statement=before.claim.statement,
                source_id=before.claim.source_id,
                field=next(iter(before.claim.facts), ""),
                original=before.verdict,
                current=after.verdict,
                cited_value=before.cited_value,
                current_authoritative=after.authoritative_value,
            )
        )
    return rotated


def _verdict_of(assessments: list[Assessment]) -> str:
    if any(assessment.verdict is Verdict.CONTRADICTED for assessment in assessments):
        return CORRUPTED_VERDICT
    return CLEAN_VERDICT
