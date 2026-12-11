from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from autopsy.claims import Claim, ClaimExtractor, JournalledClaimExtractor
from autopsy.events import EvidenceChain
from autopsy.sources import SourceRegistry

SYSTEM_PROMPT = (
    "You are a forensic claim extractor. You read documents an AI agent was shown "
    "and list every factual claim the agent would have formed from them. "
    "Respond with JSON only: a list of objects with keys 'statement' (the claim as "
    "the agent would believe it), 'source_id' (the exact doc_id the claim came from) "
    "and 'facts' (an object of field names to the values the document showed). "
    "Never invent doc_ids or fields that are not in the documents."
)


class ChatClient(Protocol):
    def complete(self, system: str, user: str) -> str: ...


class LLMError(RuntimeError):
    pass


class LLMExtractionError(RuntimeError):
    pass


Urlopen = Callable[[urllib.request.Request], Any]


@dataclass(frozen=True)
class HttpChatClient:
    """Minimal OpenAI-compatible chat client, built on the standard library."""

    base_url: str
    model: str
    api_key: str = ""
    timeout: float = 30.0
    urlopen: Urlopen = urllib.request.urlopen
    last_usage: dict[str, Any] | None = field(default=None, compare=False, repr=False)

    def complete(self, system: str, user: str) -> str:
        request = self._request(system, user)
        try:
            with self.urlopen(request) as response:
                payload = json.load(response)
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise LLMError(f"chat request failed: {error}") from error
        object.__setattr__(self, "last_usage", self._usage(payload))
        return self._content(payload)

    @staticmethod
    def _usage(payload: dict[str, Any]) -> dict[str, Any] | None:
        usage = payload.get("usage")
        return usage if isinstance(usage, dict) else None

    def _request(self, system: str, user: str) -> urllib.request.Request:
        url = self.base_url.rstrip("/") + "/chat/completions"
        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return urllib.request.Request(url, data=body, headers=headers)

    @staticmethod
    def _content(payload: dict[str, Any]) -> str:
        try:
            content = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as error:
            raise LLMError(f"unexpected chat response: {error}") from error
        if not isinstance(content, str):
            raise LLMError("chat response content is not a string")
        return content


@dataclass
class LLMClaimExtractor:
    """Extracts claims from raw observed documents with an LLM.

    Drop-in replacement for JournalledClaimExtractor: the forensic pipeline
    only sees a ClaimExtractor. The model's output is treated as untrusted
    testimony: claims referencing documents that were never ingested are
    rejected, malformed items are dropped, and on any failure the extractor
    either falls back to the journalled record or raises LLMExtractionError.
    """

    client: ChatClient
    fallback: ClaimExtractor | None = None
    _cache: dict[str, list[Claim]] = field(default_factory=dict, repr=False)

    def extract(self, chain: EvidenceChain, registry: SourceRegistry) -> list[Claim]:
        documents = self._observed_documents(chain)
        if not documents:
            return []
        key = json.dumps(documents, sort_keys=True)
        if key in self._cache:
            return list(self._cache[key])
        try:
            raw = self.client.complete(SYSTEM_PROMPT, render_prompt(documents))
            claims = parse_claims(raw, {document["doc_id"] for document in documents})
        except LLMError as error:
            if self.fallback is None:
                raise LLMExtractionError(str(error)) from error
            return self.fallback.extract(chain, registry)
        self._cache[key] = claims
        return list(claims)

    @staticmethod
    def _observed_documents(chain: EvidenceChain) -> list[dict[str, Any]]:
        return [
            {
                "doc_id": event.payload["doc_id"],
                "origin": event.payload["origin"],
                "fields": dict(event.payload.get("fields", {})),
            }
            for event in chain
            if event.type == "document.ingested" and not event.payload.get("authoritative")
        ]


def render_prompt(documents: list[dict[str, Any]]) -> str:
    if not documents:
        return "The agent ingested no documents."
    lines = ["Documents the agent was shown:", ""]
    for document in documents:
        lines.append(f"- doc_id: {document['doc_id']} (origin: {document['origin']})")
        lines.append(f"  fields: {json.dumps(document['fields'], sort_keys=True)}")
    lines.append("")
    lines.append("List every factual claim the agent would form from these documents.")
    return "\n".join(lines)


def parse_claims(raw: str, allowed_sources: set[str]) -> list[Claim]:
    items = _load_items(raw)
    claims: list[Claim] = []
    for item in items:
        claim = _claim_from(item, allowed_sources)
        if claim is not None:
            claims.append(claim)
    return claims


def _load_items(raw: str) -> list[Any]:
    parsed: Any = None
    for candidate in _candidates(raw):
        try:
            parsed = json.loads(candidate)
            break
        except ValueError:
            continue
    if parsed is None:
        raise LLMError("model returned no parsable JSON")
    if isinstance(parsed, dict):
        parsed = parsed.get("claims", [])
    if not isinstance(parsed, list):
        raise LLMError("model returned JSON that is not a list of claims")
    return parsed


def _candidates(raw: str) -> list[str]:
    stripped = _strip_fence(raw)
    candidates = [stripped]
    first = stripped.find("[")
    last = stripped.rfind("]")
    if first != -1 and last > first:
        candidates.append(stripped[first : last + 1])
    return candidates


def _strip_fence(raw: str) -> str:
    text = raw.strip()
    start = text.find("```")
    if start == -1:
        return text
    end = text.find("```", start + 3)
    inner = text[start + 3 : end] if end != -1 else text[start + 3 :]
    first_newline = inner.find("\n")
    if first_newline != -1:
        inner = inner[first_newline + 1 :]
    return inner.strip()


def _claim_from(item: Any, allowed_sources: set[str]) -> Claim | None:
    if not isinstance(item, dict):
        return None
    statement = item.get("statement")
    source_id = item.get("source_id")
    facts = item.get("facts", {})
    if not isinstance(statement, str) or not statement.strip():
        return None
    if not isinstance(source_id, str) or source_id not in allowed_sources:
        return None
    if not isinstance(facts, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in facts.items()
    ):
        return None
    return Claim(statement=statement, source_id=source_id, facts=dict(facts))


def extractor_from_env(
    base_url: str,
    model: str,
    api_key: str,
    urlopen: Urlopen = urllib.request.urlopen,
) -> LLMClaimExtractor:
    client = HttpChatClient(
        base_url=base_url, model=model, api_key=api_key, urlopen=urlopen
    )
    return LLMClaimExtractor(client=client, fallback=JournalledClaimExtractor())
