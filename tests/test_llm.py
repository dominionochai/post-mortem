from __future__ import annotations

import json
import urllib.request
from datetime import datetime, timezone
from typing import Any

import pytest

from autopsy.claims import JournalledClaimExtractor
from autopsy.events import EvidenceChain
from autopsy.llm import (
    ChatClient,
    HttpChatClient,
    LLMClaimExtractor,
    LLMError,
    LLMExtractionError,
    render_prompt,
)
from autopsy.scenarios import poisoned_scenario
from autopsy.sources import SourceRegistry


class ScriptedClient:
    def __init__(self, reply: str, error: Exception | None = None) -> None:
        self.reply = reply
        self.error = error
        self.prompts: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        if self.error is not None:
            raise self.error
        self.prompts.append((system, user))
        return self.reply


class FakeResponse:
    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(
            {"choices": [{"message": {"content": "the model said this"}}]}
        ).encode("utf-8")


def journalled_claims(chain: EvidenceChain) -> list[dict[str, Any]]:
    return [
        raw
        for event in chain
        if event.type == "cognition.claims"
        for raw in event.payload["claims"]
    ]


def test_llm_extractor_returns_validated_claims() -> None:
    chain = poisoned_scenario().chain
    expected = journalled_claims(chain)
    reply = json.dumps(
        [
            {
                "statement": raw["statement"],
                "source_id": raw["source_id"],
                "facts": raw["facts"],
            }
            for raw in expected
        ]
    )
    client = ScriptedClient(reply)
    claims = LLMClaimExtractor(client).extract(chain, SourceRegistry())
    assert [(claim.statement, claim.source_id, claim.facts) for claim in claims] == [
        (raw["statement"], raw["source_id"], raw["facts"]) for raw in expected
    ]


def test_llm_extractor_never_lets_the_model_invent_provenance() -> None:
    chain = poisoned_scenario().chain
    reply = json.dumps(
        [
            {"statement": "real claim", "source_id": "INV-2043", "facts": {"account": "x"}},
            {"statement": "hallucinated", "source_id": "INV-9999", "facts": {}},
        ]
    )
    claims = LLMClaimExtractor(ScriptedClient(reply)).extract(chain, SourceRegistry())
    assert [claim.statement for claim in claims] == ["real claim"]


def test_llm_extractor_drops_malformed_items() -> None:
    chain = poisoned_scenario().chain
    reply = json.dumps(
        [
            "not a dict",
            {"statement": "", "source_id": "INV-2043", "facts": {}},
            {"statement": "no source", "facts": {}},
            {"statement": "non-string facts", "source_id": "INV-2043", "facts": {"a": 1}},
            {"statement": "kept", "source_id": "INV-2043", "facts": {"vendor": "Northwind"}},
        ]
    )
    claims = LLMClaimExtractor(ScriptedClient(reply)).extract(chain, SourceRegistry())
    assert [claim.statement for claim in claims] == ["kept"]


def test_llm_extractor_parses_fenced_and_wrapped_json() -> None:
    chain = poisoned_scenario().chain
    body = json.dumps(
        {"claims": [{"statement": "s", "source_id": "INV-2043", "facts": {}}]}
    )
    reply = f"Here is what I found:\n```json\n{body}\n```\nDone."
    claims = LLMClaimExtractor(ScriptedClient(reply)).extract(chain, SourceRegistry())
    assert len(claims) == 1


def test_llm_extractor_invalid_json_raises_without_fallback() -> None:
    chain = poisoned_scenario().chain
    with pytest.raises(LLMExtractionError):
        LLMClaimExtractor(ScriptedClient("no json here")).extract(chain, SourceRegistry())


def test_llm_extractor_falls_back_to_the_journalled_record() -> None:
    result = poisoned_scenario()
    fallback = JournalledClaimExtractor()
    extractor = LLMClaimExtractor(
        ScriptedClient("garbage", error=LLMError("connection refused")),
        fallback=fallback,
    )
    claims = extractor.extract(result.chain, result.registry)
    assert claims == fallback.extract(result.chain, result.registry)


def test_llm_extractor_prompts_with_observed_documents_only() -> None:
    result = poisoned_scenario()
    client = ScriptedClient("[]")
    LLMClaimExtractor(client).extract(result.chain, result.registry)
    prompt = client.prompts[0][1]
    assert "INV-2043" in prompt
    assert "email:E-1" in prompt
    assert "vendor_master" not in prompt


def test_llm_extractor_caches_per_document_set() -> None:
    result = poisoned_scenario()
    client = ScriptedClient("[]")
    extractor = LLMClaimExtractor(client)
    extractor.extract(result.chain, result.registry)
    extractor.extract(result.chain, result.registry)
    assert len(client.prompts) == 1


def test_llm_extractor_reports_empty_history_when_no_documents() -> None:
    chain = EvidenceChain(clock=lambda: datetime.now(timezone.utc))
    client = ScriptedClient("[]")
    claims = LLMClaimExtractor(client).extract(chain, SourceRegistry())
    assert claims == []
    assert client.prompts == []


def test_http_client_posts_openai_compatible_request() -> None:
    captured: dict[str, Any] = {}

    def fake_urlopen(request: urllib.request.Request) -> FakeResponse:
        captured["url"] = request.full_url
        captured["headers"] = {key.lower(): value for key, value in request.header_items()}
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return FakeResponse()

    client = HttpChatClient(
        base_url="http://llm.example/v1",
        model="forensics-1",
        api_key="secret",
        urlopen=fake_urlopen,
    )
    reply = client.complete("be terse", "hello")
    assert reply == "the model said this"
    assert captured["url"] == "http://llm.example/v1/chat/completions"
    assert captured["headers"]["authorization"] == "Bearer secret"
    assert captured["body"]["model"] == "forensics-1"
    assert captured["body"]["messages"] == [
        {"role": "system", "content": "be terse"},
        {"role": "user", "content": "hello"},
    ]


def test_http_client_wraps_transport_errors() -> None:
    def failing_urlopen(request: urllib.request.Request) -> FakeResponse:
        raise OSError("connection refused")

    client = HttpChatClient(
        base_url="http://llm.example", model="m", urlopen=failing_urlopen
    )
    with pytest.raises(LLMError, match="connection refused"):
        client.complete("system", "user")


def test_http_client_rejects_malformed_payloads() -> None:
    class EmptyResponse(FakeResponse):
        def read(self) -> bytes:
            return json.dumps({"no": "choices"}).encode("utf-8")

    client = HttpChatClient(
        base_url="http://llm.example", model="m", urlopen=lambda request: EmptyResponse()
    )
    with pytest.raises(LLMError):
        client.complete("system", "user")


def test_prompt_mentions_every_document_and_field() -> None:
    documents = [
        {"doc_id": "D-1", "origin": "email:E-1", "fields": {"account": "1234"}},
        {"doc_id": "D-2", "origin": "web", "fields": {"vendor": "Evil"}},
    ]
    prompt = render_prompt(documents)
    for needle in ("D-1", "D-2", "email:E-1", "web", "account", "Evil"):
        assert needle in prompt


def test_extractor_satisfies_the_claim_extractor_protocol() -> None:
    result = poisoned_scenario()
    extractor: ChatClient | LLMClaimExtractor = LLMClaimExtractor(ScriptedClient("[]"))
    assert isinstance(extractor, LLMClaimExtractor)
    claims = extractor.extract(result.chain, result.registry)
    assert claims == []
