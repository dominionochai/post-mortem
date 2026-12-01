from __future__ import annotations

from autopsy.claims import Assessment, Claim, Verdict
from autopsy.sources import SourceDocument, SourceRegistry


class ClaimVerifier:
    """Verifies each claim against every copy of the source the swarm was
    shown, then cross-checks against the authoritative record when one exists.

    A claim is VERIFIED only when it matches what the agent was shown (or the
    authoritative record) and is not contradicted by that record. Contradiction
    is decided by the authoritative record first: a poisoned copy can make a
    lie look locally consistent, but it cannot outvote the truth. Anything not
    proven is CONTRADICTED (with evidence) or UNVERIFIABLE — never trusted.
    """

    def __init__(self, registry: SourceRegistry) -> None:
        self._registry = registry

    def verify(self, claim: Claim) -> Assessment:
        copies = self._registry.find(claim.source_id)
        authoritative = self._registry.authoritative(claim.source_id)
        if not copies and authoritative is None:
            return Assessment(
                claim,
                Verdict.UNVERIFIABLE,
                "cited source was never shown to the agent",
            )

        for name, value in claim.facts.items():
            expected = self._value_of(authoritative, name)
            if expected is not None and expected != value:
                return Assessment(
                    claim,
                    Verdict.CONTRADICTED,
                    f"contradicts the authoritative record on '{name}'",
                    cited_value=self._matching_copy_value(copies, name, value),
                    authoritative_value=expected,
                )
            if self._matching_copy_value(copies, name, value) is not None:
                continue
            if self._field_observed(copies, name):
                if expected is not None:
                    continue
                return Assessment(
                    claim,
                    Verdict.CONTRADICTED,
                    f"no observed copy of '{claim.source_id}' contains '{name}={value}'",
                    cited_value=self._first_copy_value(copies, name),
                    authoritative_value=expected,
                )
            if expected is not None:
                continue
            return Assessment(
                claim,
                Verdict.UNVERIFIABLE,
                f"field '{name}' is absent from every observed copy of '{claim.source_id}'",
            )

        if authoritative is None and not copies:
            return Assessment(
                claim, Verdict.UNVERIFIABLE, "nothing observed to verify against"
            )
        return Assessment(
            claim,
            Verdict.VERIFIED,
            "matches what the agent was shown and the authoritative record",
        )

    @staticmethod
    def _value_of(document: SourceDocument | None, name: str) -> str | None:
        if document is None:
            return None
        return document.fields.get(name)

    @staticmethod
    def _matching_copy_value(
        copies: list[SourceDocument], name: str, value: str
    ) -> str | None:
        for copy in copies:
            if copy.fields.get(name) == value:
                return value
        return None

    @staticmethod
    def _field_observed(copies: list[SourceDocument], name: str) -> bool:
        return any(name in copy.fields for copy in copies)

    @staticmethod
    def _first_copy_value(copies: list[SourceDocument], name: str) -> str | None:
        for copy in copies:
            if name in copy.fields:
                return copy.fields[name]
        return None
