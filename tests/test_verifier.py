from __future__ import annotations

from datetime import datetime, timezone

from autopsy.claims import Claim, JournalledClaimExtractor, Verdict
from autopsy.events import EvidenceChain
from autopsy.scenarios import SteadyClock
from autopsy.sources import SourceRegistry
from autopsy.verifier import ClaimVerifier


def make_registry() -> SourceRegistry:
    return SourceRegistry()


def make_chain() -> EvidenceChain:
    return EvidenceChain(clock=SteadyClock(datetime(2026, 2, 1, 9, 0, 0, tzinfo=timezone.utc)))


def test_verified_when_source_and_authority_agree() -> None:
    registry = make_registry()
    registry.register("D-1", "email_attachment", {"account": "A-1"}, origin="email:E-1")
    registry.register(
        "D-1", "vendor_master", {"account": "A-1"}, origin="vendor_master", authoritative=True
    )
    claim = Claim("pay to A-1", "D-1", {"account": "A-1"})

    assessment = ClaimVerifier(registry).verify(claim)

    assert assessment.verdict is Verdict.VERIFIED


def test_contradicted_when_cited_source_disagrees() -> None:
    registry = make_registry()
    registry.register("D-1", "email_attachment", {"account": "A-2"}, origin="email:E-1")
    claim = Claim("pay to A-1", "D-1", {"account": "A-1"})

    assessment = ClaimVerifier(registry).verify(claim)

    assert assessment.verdict is Verdict.CONTRADICTED
    assert assessment.cited_value == "A-2"


def test_contradicted_when_authoritative_record_disagrees() -> None:
    registry = make_registry()
    registry.register("D-1", "email_attachment", {"account": "A-2"}, origin="email:E-1")
    registry.register(
        "D-1", "vendor_master", {"account": "A-1"}, origin="vendor_master", authoritative=True
    )
    claim = Claim("pay to A-2", "D-1", {"account": "A-2"})

    assessment = ClaimVerifier(registry).verify(claim)

    assert assessment.verdict is Verdict.CONTRADICTED
    assert assessment.cited_value == "A-2"
    assert assessment.authoritative_value == "A-1"


def test_unverifiable_when_source_never_shown() -> None:
    registry = make_registry()
    claim = Claim("pay to A-1", "D-404", {"account": "A-1"})

    assessment = ClaimVerifier(registry).verify(claim)

    assert assessment.verdict is Verdict.UNVERIFIABLE
    assert "never shown" in assessment.reason


def test_unverifiable_when_field_absent_from_source() -> None:
    registry = make_registry()
    registry.register("D-1", "email_attachment", {"vendor": "X"}, origin="email:E-1")
    claim = Claim("pay to A-1", "D-1", {"account": "A-1"})

    assessment = ClaimVerifier(registry).verify(claim)

    assert assessment.verdict is Verdict.UNVERIFIABLE
    assert "absent" in assessment.reason


def test_extractor_reads_journalled_claims() -> None:
    chain = make_chain()
    registry = make_registry()
    claim = Claim("pay to A-1", "D-1", {"account": "A-1"})
    chain.append(
        "cognition.claims",
        {
            "claims": [
                {
                    "statement": claim.statement,
                    "source_id": claim.source_id,
                    "facts": dict(claim.facts),
                }
            ]
        },
    )

    extracted = JournalledClaimExtractor().extract(chain, registry)

    assert extracted == [claim]
