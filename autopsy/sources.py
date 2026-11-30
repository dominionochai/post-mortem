from __future__ import annotations

from dataclasses import dataclass, field

from autopsy.events import digest


@dataclass(frozen=True)
class SourceDocument:
    doc_id: str
    kind: str
    origin: str
    fields: dict[str, str]
    fingerprint: str


@dataclass
class SourceRegistry:
    """Every document the agent was ever shown, plus optional authoritative records.

    A document may exist in multiple copies (e.g. the copy attached to an email
    and the copy in the vendor master). Comparing copies is what makes injected
    content detectable after the fact.

    Observed copies and authoritative records are kept in separate namespaces:
    `find` returns only what the agent was actually shown, never the trusted record.
    """

    _documents: dict[str, list[SourceDocument]] = field(default_factory=dict, repr=False)
    _authoritative: dict[str, SourceDocument] = field(default_factory=dict, repr=False)

    def register(
        self,
        doc_id: str,
        kind: str,
        fields: dict[str, str],
        origin: str,
        authoritative: bool = False,
    ) -> SourceDocument:
        document = SourceDocument(
            doc_id=doc_id,
            kind=kind,
            origin=origin,
            fields=dict(fields),
            fingerprint=digest({"doc_id": doc_id, "fields": fields}),
        )
        if authoritative:
            self._authoritative[doc_id] = document
        else:
            self._documents.setdefault(doc_id, []).append(document)
        return document

    def find(self, doc_id: str, kind: str | None = None) -> list[SourceDocument]:
        copies = self._documents.get(doc_id, [])
        if kind is None:
            return list(copies)
        return [document for document in copies if document.kind == kind]

    def latest(self, doc_id: str) -> SourceDocument | None:
        copies = self._documents.get(doc_id)
        return copies[-1] if copies else None

    def authoritative(self, doc_id: str) -> SourceDocument | None:
        return self._authoritative.get(doc_id)

    def divergent_fields(self, doc_id: str) -> dict[str, tuple[str, str, str]]:
        """Map each differing field to (shown value, authoritative value, origin)."""
        authoritative = self._authoritative.get(doc_id)
        if authoritative is None:
            return {}
        divergences: dict[str, tuple[str, str, str]] = {}
        for copy in self.find(doc_id):
            if copy.fingerprint == authoritative.fingerprint:
                continue
            for name, shown in copy.fields.items():
                expected = authoritative.fields.get(name)
                if expected is not None and shown != expected:
                    divergences[name] = (shown, expected, copy.origin)
        return divergences
