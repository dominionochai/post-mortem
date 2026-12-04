from __future__ import annotations

from dataclasses import dataclass

from autopsy.events import EvidenceChain

TORTURED_LEXICON: dict[str, str] = {
    "counterfeit thinking": "artificial intelligence",
    "profound knowing": "deep learning",
    "mechanical cognition": "machine learning",
    "cardiac muscle death": "myocardial infarction",
    "hydro electricity": "hydroelectric power",
    "incontrovertible evidence": "conclusive evidence",
    "kindred disciplines": "related fields",
    "prestigious publication venues": "high-impact journals",
    "unalloyed assurance": "full confidence",
    "prompt undertaking": "immediate action",
}


@dataclass(frozen=True)
class TorturedPhrase:
    doc_id: str
    field: str
    phrase: str
    canonical: str


def scan_tortured_phrases(
    chain: EvidenceChain, lexicon: dict[str, str] | None = None
) -> list[TorturedPhrase]:
    """Flag document fields that recycle a canonical phrase through a known
    paraphrase (tortured phrasing) — statistical compromise detection
    without ground truth, after Cabanac et al. 2021.

    A hit does not prove fraud; it marks the source as recycled, which is
    exactly how manipulated content slips past duplicate filters.
    """
    lexicon = lexicon if lexicon is not None else TORTURED_LEXICON
    findings: list[TorturedPhrase] = []
    for event in chain:
        if event.type != "document.ingested":
            continue
        doc_id = event.payload["doc_id"]
        for field, (phrase, canonical) in _matches(event.payload, lexicon):
            findings.append(
                TorturedPhrase(
                    doc_id=doc_id, field=field, phrase=phrase, canonical=canonical
                )
            )
    return findings


def _matches(payload: dict, lexicon: dict[str, str]) -> list[tuple[str, tuple[str, str]]]:
    matches: list[tuple[str, tuple[str, str]]] = []
    fields: dict[str, str] = dict(payload.get("fields", {}))
    for key, value in dict(payload.get("context", {})).items():
        fields[f"context.{key}"] = str(value)
    lowered = {name: text.lower() for name, text in fields.items()}
    for phrase, canonical in lexicon.items():
        needle = phrase.lower()
        for name, text in lowered.items():
            if needle in text:
                matches.append((name, (phrase, canonical)))
    return matches
