from __future__ import annotations

import json
from typing import Any

import pytest

from autopsy import telemetry
from autopsy.events import EvidenceChain
from autopsy.llm import LLMClaimExtractor
from autopsy.scenarios import poisoned_scenario

try:
    from sentry_sdk.transport import Transport as _SentryTransport
except ImportError:
    _SentryTransport = object


def _attr(span: dict[str, Any], key: str) -> Any:
    attributes = span.get("attributes") or {}
    if key in attributes:
        value = attributes[key]
        return value.get("value") if isinstance(value, dict) else value
    return (span.get("data") or {}).get(key)


def _spans(transport: Any) -> list[dict[str, Any]]:
    spans: list[dict[str, Any]] = []
    for kind, payload in transport.events:
        if kind == "envelope":
            for item in payload.items:
                body = getattr(item.payload, "json", None) or {}
                spans.extend(body.get("items", []))
        else:
            spans.extend(payload.get("spans", []))
    return spans


def _events(transport: Any) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for kind, payload in transport.events:
        if kind == "event":
            events.append(payload)
            continue
        for item in payload.items:
            if item.type == "event":
                body = getattr(item.payload, "json", None)
                if isinstance(body, dict):
                    events.append(body)
    return events


class CaptureTransport(_SentryTransport):
    def __init__(self, options: Any = None) -> None:
        if _SentryTransport is not object:
            super().__init__(options)
        self.events: list[tuple[str, Any]] = []

    def capture_event(self, event: dict[str, Any]) -> None:
        self.events.append(("event", event))

    def capture_envelope(self, envelope: Any) -> None:
        self.events.append(("envelope", envelope))

    def is_healthy(self) -> bool:
        return True

    def flush(self, timeout: float, callback: Any = None) -> bool:
        return True

    def kill(self) -> None:
        return None


def _drain() -> None:
    sentry_sdk = pytest.importorskip("sentry_sdk")
    client = sentry_sdk.get_client()
    batcher = getattr(client, "span_batcher", None)
    if batcher is not None:
        batcher.flush()
    client.flush()


@pytest.fixture()
def capture() -> Any:
    sentry_sdk = pytest.importorskip("sentry_sdk")
    telemetry._state["initialized"] = False
    sentry_sdk.init(
        dsn="http://public@localhost/1",
        transport=CaptureTransport,
        traces_sample_rate=1.0,
    )
    telemetry._state["initialized"] = True
    transport = sentry_sdk.get_client().transport
    transport.events = []
    telemetry._state["current_case"] = None
    yield transport
    telemetry._state["current_case"] = None


def test_noop_without_sentry_keeps_the_chain_intact() -> None:
    telemetry._state["initialized"] = False
    chain = EvidenceChain()
    instrumented = telemetry.instrument_journal(chain)
    instrumented.append("document.ingested", {"doc_id": "D-1", "origin": "email:E-1"})
    with telemetry.start_case("CASE-NOP", scenario="s", world="w", agent_name="a"):
        pass
    assert telemetry.start_case("CASE-NOP").inner is None
    assert telemetry.verdict("CASE-NOP", "v", "digest").inner is None
    assert chain.integrity().valid
    assert len(chain) == 2


def test_case_span_carries_forensic_context(capture: Any) -> None:
    with telemetry.start_case(
        "CASE-CTX", scenario="swapped bank account", world="observed", agent_name="payments"
    ):
        pass
    _drain()
    case_spans = [s for s in _spans(capture) if _attr(s, "case_id") == "CASE-CTX"]
    assert len(case_spans) == 1
    root = case_spans[0]
    assert root["name"] == "case CASE-CTX"
    assert _attr(root, "sentry.op") == "ai.agent"
    assert _attr(root, "scenario") == "swapped bank account"
    assert _attr(root, "world") == "observed"
    assert _attr(root, "agent_name") == "payments"


def test_journal_events_become_tool_and_verify_spans(capture: Any) -> None:
    with telemetry.start_case("CASE-J"):
        chain = EvidenceChain()
        telemetry.instrument_journal(chain)
        chain.append("document.ingested", {"doc_id": "INV-2043", "origin": "email:E-1"})
        chain.append(
            "cognition.claims",
            {"claims": [{"statement": "s", "source_id": "INV-2043", "facts": {}}]},
        )
        chain.append(
            "action.requested",
            {"action": "pay_invoice", "params": {"account": "1234"}},
        )
    _drain()
    spans = {span["name"]: span for span in _spans(capture)}
    document = spans["document.ingested"]
    cognition = spans["cognition.claims"]
    action = spans["action.requested"]
    assert _attr(document, "sentry.op") == "belief.verify"
    assert _attr(document, "source_id") == "INV-2043"
    assert _attr(document, "verified") is True
    assert _attr(cognition, "sentry.op") == "belief.verify"
    assert _attr(cognition, "claim_hash")
    assert _attr(cognition, "source_id") == "INV-2043"
    assert _attr(action, "sentry.op") == "ai.tool"
    assert _attr(action, "verified") is True
    assert all(_attr(span, "case_id") == "CASE-J" for span in (document, cognition, action))


def test_frozen_action_is_failed_fatal_and_issued(capture: Any) -> None:
    with telemetry.start_case("CASE-F"):
        chain = EvidenceChain()
        telemetry.instrument_journal(chain)
        chain.append(
            "action.frozen",
            {
                "action": "pay_invoice",
                "params": {"account": "7729-0031-8804"},
                "violations": [
                    {
                        "kind": "CONTRADICTED_BELIEF",
                        "param": "account",
                        "value": "7729-0031-8804",
                    }
                ],
            },
        )
    _drain()
    frozen = [s for s in _spans(capture) if s["name"] == "action.frozen"]
    assert len(frozen) == 1
    assert frozen[0]["status"] == "error"
    assert _attr(frozen[0], "verified") is False
    assert "CONTRADICTED_BELIEF" in str(_attr(frozen[0], "frozen_reason"))
    fatal = [e for e in _events(capture) if e.get("level") == "fatal"]
    assert len(fatal) == 1
    assert "pay_invoice" in fatal[0]["message"]
    assert fatal[0]["contexts"]["trace"]["op"] == "ai.tool"


def test_verdict_span_binds_verdict_to_chain_head(capture: Any) -> None:
    chain = poisoned_scenario().chain
    with telemetry.start_case("CASE-V"):
        telemetry.verdict("CASE-V", "The agent did not malfunction.", chain[-1].hash)
    _drain()
    verdicts = [s for s in _spans(capture) if s["name"] == "verdict CASE-V"]
    assert len(verdicts) == 1
    assert _attr(verdicts[0], "sentry.op") == "forensics.verdict"
    assert _attr(verdicts[0], "verdict") == "The agent did not malfunction."
    assert _attr(verdicts[0], "journal_digest") == chain[-1].hash


def test_swarm_agents_share_the_conversation_id(capture: Any) -> None:
    with (
        telemetry.start_case("CASE-SWARM"),
        telemetry.start_agent("controller"),
        telemetry.start_agent("payments"),
    ):
        pass
    _drain()
    agents = [
        s
        for s in _spans(capture)
        if _attr(s, "sentry.op") == "ai.agent" and _attr(s, "agent_name")
    ]
    by_name = {_attr(span, "agent_name"): span for span in agents}
    assert set(by_name) == {"controller", "payments"}
    assert (
        _attr(by_name["controller"], "conversation_id")
        == _attr(by_name["payments"], "conversation_id")
        == "CASE-SWARM"
    )


def test_counterfactual_worlds_are_tagged(capture: Any) -> None:
    with telemetry.start_case("CASE-2043"):
        with telemetry.start_replay("CASE-2043", "poisoned"):
            pass
        with telemetry.start_replay("CASE-2043", "rebuilt"):
            pass
    _drain()
    replays = [s for s in _spans(capture) if s["name"].startswith("counterfactual ")]
    assert {_attr(span, "world") for span in replays} == {"poisoned", "rebuilt"}
    assert all(_attr(span, "case_id") == "CASE-2043" for span in replays)


class FakeChatClient:
    model = "gpt-4o"

    def __init__(self, usage: dict[str, Any] | None = None) -> None:
        self.last_usage = usage
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return "the model said this"


def test_llm_span_reports_provider_usage_and_cost(capture: Any) -> None:
    with telemetry.start_case("CASE-LLM"):
        client = telemetry.instrument_llm_client(
            FakeChatClient(usage={"prompt_tokens": 100, "completion_tokens": 40})
        )
        reply = client.complete("be terse", "hello")
    _drain()
    assert reply == "the model said this"
    chat = [s for s in _spans(capture) if s["name"] == "gpt-4o"]
    assert len(chat) == 1
    span = chat[0]
    assert _attr(span, "sentry.op") == "ai.chat"
    assert _attr(span, "usage.prompt_tokens") == 100
    assert _attr(span, "usage.completion_tokens") == 40
    assert _attr(span, "usage.total_tokens") == 140
    assert _attr(span, "usage_estimated") is False
    assert _attr(span, "usage.cost_usd") == pytest.approx(
        100 / 1e6 * 2.5 + 40 / 1e6 * 10.0
    )


def test_llm_span_estimates_usage_when_provider_omits_it(capture: Any) -> None:
    with telemetry.start_case("CASE-LLM2"):
        client = telemetry.instrument_llm_client(FakeChatClient(usage=None))
        client.complete("sys", "user")
    _drain()
    chat = [s for s in _spans(capture) if s["name"] == "gpt-4o"]
    assert len(chat) == 1
    span = chat[0]
    assert _attr(span, "usage_estimated") is True
    prompt = _attr(span, "usage.prompt_tokens")
    completion = _attr(span, "usage.completion_tokens")
    assert prompt == telemetry.estimate_tokens("sys") + telemetry.estimate_tokens("user")
    assert completion == telemetry.estimate_tokens("the model said this")
    assert _attr(span, "usage.total_tokens") == prompt + completion


def test_instrument_llm_client_wraps_extractor_in_place() -> None:
    extractor = LLMClaimExtractor(FakeChatClient())
    instrumented = telemetry.instrument_llm_client(extractor)
    assert instrumented is extractor
    assert isinstance(extractor.client, telemetry._InstrumentedChatClient)


def test_llm_span_failure_marks_the_span_failed(capture: Any) -> None:
    class ExplodingClient(FakeChatClient):
        def complete(self, system: str, user: str) -> str:
            raise RuntimeError("connection refused")

    with telemetry.start_case("CASE-LLM3"):
        client = telemetry.instrument_llm_client(ExplodingClient())
        with pytest.raises(RuntimeError, match="connection refused"):
            client.complete("sys", "user")
    _drain()
    chat = [s for s in _spans(capture) if s["name"] == "gpt-4o"]
    assert len(chat) == 1
    assert chat[0]["status"] == "error"


def test_estimate_cost_is_honest_about_unknown_models() -> None:
    assert telemetry.estimate_cost("gpt-4o", 1_000_000, 0) == 2.5
    assert telemetry.estimate_cost("gpt-4o-2024-08-06", 1_000_000, 1_000_000) == 12.5
    assert telemetry.estimate_cost("totally-unknown-model", 10, 10) is None


def test_full_case_run_emits_the_forensic_trace(capture: Any) -> None:
    from autopsy.cli import build_cases
    from autopsy.counterfactual import CounterfactualEngine
    from autopsy.forensics import ForensicReconstructor
    from autopsy.scenarios import agent_factory, clock_factory

    engine = CounterfactualEngine(
        agent_factory=agent_factory, clock_factory=clock_factory
    )
    build_cases(ForensicReconstructor(counterfactual=engine))
    _drain()
    spans = _spans(capture)
    case_2043 = [s for s in spans if _attr(s, "case_id") == "CASE-2043"]
    assert case_2043
    assert any(s["name"] == "case CASE-2043" for s in case_2043)
    assert any(_attr(s, "sentry.op") == "ai.tool" for s in case_2043)
    replays = {
        _attr(s, "world")
        for s in spans
        if s["name"].startswith("counterfactual ")
        and _attr(s, "case_id") == "CASE-2043"
    }
    assert replays == {"poisoned", "rebuilt"}
    verdicts = [s for s in spans if s["name"] == "verdict CASE-2043"]
    assert len(verdicts) == 1
    assert _attr(verdicts[0], "journal_digest")
    documents = [
        s
        for s in case_2043
        if _attr(s, "sentry.op") == "belief.verify"
        and _attr(s, "event_type") == "document.ingested"
    ]
    assert documents
    assert json.dumps(str(_attr(documents[0], "event_hash")))
