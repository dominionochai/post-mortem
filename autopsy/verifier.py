from __future__ import annotations

from autopsy.claims import Assessment, Claim, Verdict
from autopsy.sources import SourceRegistry


class ClaimVerifier:
    """Verifies each claim against the source the agent was shown, then
    cross-checks against the authoritative record when one exists.

    A claim is only VERIFIED when it matches its cited source and is not
    contradicted by an authoritative record. Anything else is either
    CONTRADICTED (with evidence) or UNVERIFIABLE — never silently trusted.
    """

    def __init__(self, registry: SourceRegistry) -> None:
        self._registry = registry

    def verify(self, claim: Claim) -> Assessment:
        copies = self._registry.find(claim.source_id)
        if not copies:
            return Assessment(
                claim,
                Verdict.UNVERIFIABLE,
                "cited source was never shown to the agent",
            )
        shown = copies[-1]
        authoritative = self._registry.authoritative(claim.source_id)

        for name, value in claim.facts.items():
            cited = shown.fields.get(name)
            if cited is None:
                return Assessment(
                    claim,
                    Verdict.UNVERIFIABLE,
                    f"field '{name}' is absent from the cited source",
                    cited_value=None,
                    authoritative_value=self._auth_value(authoritative, name),
                )
            if cited != value:
                return Assessment(
                    claim,
                    Verdict.CONTRADICTED,
                    f"claim disagrees with its own cited source on '{name}'",
                    cited_value=cited,
                    authoritative_value=self._auth_value(authoritative, name),
                )
            expected = self._auth_value(authoritative, name)
            if expected is not None and expected != value:
                return Assessment(
                    claim,
                    Verdict.CONTRADICTED,
                    f"claim matches the document the agent was shown, but contradicts "
                    f"the authoritative record on '{name}'",
                    cited_value=cited,
                    authoritative_value=expected,
                )

        if authoritative is None:
            return Assessment(
                claim,
                Verdict.VERIFIED,
                "matches the source the agent was shown (no authoritative record to cross-check)",
            )
        return Assessment(
            claim,
            Verdict.VERIFIED,
            "matches the cited source and the authoritative record",
        )

    @staticmethod
    def _auth_value(authoritative, name: str) -> str | None:
        if authoritative is None:
            return None
        return authoritative.fields.get(name)
