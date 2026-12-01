from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from autopsy.events import EvidenceChain
from autopsy.sources import SourceRegistry


class Verdict(str, Enum):
    VERIFIED = "VERIFIED"
    CONTRADICTED = "CONTRADICTED"
    UNVERIFIABLE = "UNVERIFIABLE"


@dataclass(frozen=True)
class Claim:
    statement: str
    source_id: str
    facts: dict[str, str]


@dataclass(frozen=True)
class Assessment:
    claim: Claim
    verdict: Verdict
    reason: str
    cited_value: str | None = None
    authoritative_value: str | None = None


class ClaimExtractor(Protocol):
    def extract(self, chain: EvidenceChain, registry: SourceRegistry) -> list[Claim]:
        """Recover the claims the agent formed, from the journalled evidence."""
        ...


class JournalledClaimExtractor:
    """Extracts claims from explicit cognition events recorded by the runtime.

    The LLM-backed extractor is a drop-in replacement for this class; the
    forensic pipeline does not care where claims came from.
    """

    def extract(self, chain: EvidenceChain, registry: SourceRegistry) -> list[Claim]:
        claims: list[Claim] = []
        for event in chain:
            if event.type != "cognition.claims":
                continue
            for raw in event.payload.get("claims", []):
                claims.append(
                    Claim(
                        statement=raw["statement"],
                        source_id=raw["source_id"],
                        facts=dict(raw["facts"]),
                    )
                )
        return claims
