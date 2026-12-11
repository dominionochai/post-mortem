from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

try:
    import sentry_sdk
except ImportError:  # pragma: no cover - exercised only without the extra
    sentry_sdk = None

DSN_ENV = "AUTOPSY_SENTRY_DSN"

AGENT_OP = "ai.agent"
TOOL_OP = "ai.tool"
CHAT_OP = "ai.chat"
VERIFY_OP = "belief.verify"
VERDICT_OP = "forensics.verdict"

_PRICE_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4-turbo": (10.00, 30.00),
    "o3": (2.00, 8.00),
    "o4-mini": (1.10, 4.40),
}

_state: dict[str, Any] = {"initialized": False, "current_case": None}


class _NoopSpan:
    """Stand-in used when Sentry is absent or disabled: every call is a no-op."""

    def __enter__(self) -> _NoopSpan:
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def set_data(self, key: str, value: Any) -> None:
        return None

    def set_tag(self, key: str, value: Any) -> None:
        return None

    def set_status(self, status: str) -> None:
        return None

    def finish(self, end_timestamp: float | None = None) -> None:
        return None


def _root_span(op: str, name: str) -> Any:
    """A trace root: start_transaction on sentry-sdk 2.x, start_span on 3.x."""
    starter = getattr(sentry_sdk, "start_transaction", None)
    if starter is not None:
        return starter(op=op, name=name)
    return sentry_sdk.start_span(name=name, attributes={"sentry.op": op})


def _span_apply(inner: Any, key: str, value: Any) -> None:
    if hasattr(inner, "set_data"):
        inner.set_data(key, value)
    else:
        inner.set_attribute(key, value)


def _span_fail(inner: Any, status: str) -> None:
    if hasattr(inner, "set_status"):
        inner.set_status(status)
    else:
        inner.status = "error"

def _child_span(op: str, name: str) -> Any:
    """A child span: op kwarg on sentry-sdk 2.x, sentry.op attribute on 3.x."""
    if hasattr(sentry_sdk, "start_transaction"):
        return sentry_sdk.start_span(op=op, name=name)
    return sentry_sdk.start_span(name=name, attributes={"sentry.op": op})


def _span_end(inner: Any, end_timestamp: float | None = None) -> None:
    end = getattr(inner, "end", None)
    if end is not None:
        end(end_timestamp)
    else:
        inner.finish(end_timestamp)


@dataclass
class Span:
    """Uniform wrapper over a Sentry span/transaction, or the no-op.

    Works with sentry-sdk 2.x (set_data/set_status/finish) and 3.x
    (set_attribute/status property/end) alike.
    """

    inner: Any = None
    data: dict[str, Any] = field(default_factory=dict)

    def __enter__(self) -> Span:
        if self.inner is not None:
            self.inner.__enter__()
        return self

    def __exit__(self, *args: object) -> bool:
        if self.inner is not None:
            self.inner.__exit__(*args)
        return False

    def set_data(self, key: str, value: Any) -> Span:
        self.data[key] = value
        if self.inner is not None:
            _span_apply(self.inner, key, value)
        return self

    def set_tag(self, key: str, value: Any) -> Span:
        return self.set_data(key, value)

    def set_status(self, status: str) -> Span:
        if self.inner is not None:
            _span_fail(self.inner, status)
        return self

    def finish(self, end_timestamp: float | None = None) -> Span:
        if self.inner is not None:
            _span_end(self.inner, end_timestamp)
        return self


def enable(dsn: str, **options: Any) -> bool:
    """Initialize Sentry with an explicit DSN. Returns True when tracing is on."""
    if sentry_sdk is None:
        return False
    if not _state["initialized"]:
        sentry_sdk.init(
            dsn=dsn,
            traces_sample_rate=options.pop("traces_sample_rate", 1.0),
            **options,
        )
        _state["initialized"] = True
    return True


def init_from_env(environ: dict[str, str] | None = None) -> bool:
    """Initialize Sentry only when AUTOPSY_SENTRY_DSN is set; no-op otherwise."""
    dsn = (environ if environ is not None else os.environ).get(DSN_ENV, "").strip()
    if not dsn:
        return False
    return enable(dsn)


def enabled() -> bool:
    return bool(_state["initialized"]) and sentry_sdk is not None


def current_case() -> str | None:
    return _state["current_case"]


def start_case(
    case_id: str, scenario: str = "", world: str = "", agent_name: str = ""
) -> Span:
    """Root span for a forensic case: op='ai.agent', name='case {case_id}'."""
    if not enabled():
        return Span()
    span = Span(_root_span(AGENT_OP, f"case {case_id}"))
    span.set_data("case_id", case_id)
    span.set_data("scenario", scenario)
    span.set_data("world", world)
    if agent_name:
        span.set_data("agent_name", agent_name)
    _state["current_case"] = case_id
    return span


def start_agent(agent_name: str, conversation_id: str | None = None) -> Span:
    """One agent run inside a case; conversation_id links a swarm cascade."""
    if not enabled():
        return Span()
    span = Span(_child_span(AGENT_OP, f"agent {agent_name}"))
    span.set_data("agent_name", agent_name)
    span.set_data(
        "conversation_id", conversation_id or _state["current_case"] or agent_name
    )
    if _state["current_case"] is not None:
        span.set_data("case_id", _state["current_case"])
    return span


def start_replay(case_id: str, world: str) -> Span:
    """Counterfactual re-run of a case in the poisoned or rebuilt world."""
    if not enabled():
        return Span()
    span = Span(_child_span(AGENT_OP, f"counterfactual {world}"))
    span.set_data("case_id", case_id)
    span.set_data("world", world)
    return span


def event_span(event: Any) -> Span:
    """Child span for one evidence-chain event.

    Actions become tool spans, audits (documents and cognition) become
    belief.verify spans; a frozen action is marked failed and fatal.
    """
    if not enabled():
        return Span()
    payload = getattr(event, "payload", {}) or {}
    event_type = getattr(event, "type", "")
    is_action = event_type.startswith("action.")
    verified = event_type != "action.frozen"
    span = Span(
        _child_span(TOOL_OP if is_action else VERIFY_OP, event_type)
    )
    span.set_data("event_type", event_type)
    span.set_data("event_index", getattr(event, "index", None))
    if _state["current_case"] is not None:
        span.set_data("case_id", _state["current_case"])
    span.set_data("event_hash", getattr(event, "hash", ""))
    span.set_data("verified", verified)
    source_id = payload.get("doc_id") or payload.get("source_id")
    if isinstance(source_id, str) and source_id:
        span.set_data("source_id", source_id)
    claims = payload.get("claims")
    if isinstance(claims, list) and claims:
        span.set_data("claim_hash", _claim_digest(claims))
        first = claims[0]
        if isinstance(first, dict) and isinstance(first.get("source_id"), str):
            span.set_data("source_id", first["source_id"])
    if event_type == "action.frozen":
        span.set_data("frozen_reason", _violation_summary(payload))
        span.set_status("internal_error")
        freeze_event(
            str(payload.get("action", "unknown")),
            _violation_summary(payload),
        )
    return span


def instrument_journal(chain: Any) -> Any:
    """Hook chain.append() so every evidence event emits a child span."""
    original = chain.append

    def journalling_append(event_type: str, payload: dict[str, Any] | None = None):
        event = original(event_type, payload)
        event_span(event).finish()
        return event

    chain.append = journalling_append
    return chain


def freeze_event(action: str, reason: str) -> Span:
    """Failed, fatal tool span for a frozen action; surfaces as a Sentry Issue."""
    if not enabled():
        return Span()
    span = Span(_child_span(TOOL_OP, f"{action} (frozen)"))
    span.set_data("action", action)
    span.set_data("frozen_reason", reason)
    span.set_data("verified", False)
    span.set_status("internal_error")
    if _state["current_case"] is not None:
        span.set_data("case_id", _state["current_case"])
    sentry_sdk.capture_message(f"action frozen: {action} — {reason}", level="fatal")
    return span


def verdict(case_id: str, verdict_text: str, journal_digest: str) -> Span:
    """Final span binding the verdict to the evidence chain's head hash."""
    if not enabled():
        return Span()
    span = Span(_child_span(VERDICT_OP, f"verdict {case_id}"))
    span.set_data("case_id", case_id)
    span.set_data("verdict", verdict_text)
    span.set_data("journal_digest", journal_digest)
    span.finish()
    return span


def instrument_llm_client(target: Any) -> Any:
    """Emit an ai.chat span around an OpenAI-compatible client call.

    Accepts any ChatClient, or an object holding one as `.client` (e.g.
    LLMClaimExtractor), which is instrumented in place.
    """
    client = getattr(target, "client", target)
    wrapper = _InstrumentedChatClient(client)
    if target is client:
        return wrapper
    target.client = wrapper
    return target


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def estimate_cost(
    model: str, prompt_tokens: int, completion_tokens: int
) -> float | None:
    price = _PRICE_PER_1M.get(model)
    if price is None:
        for known, rates in _PRICE_PER_1M.items():
            if model.startswith(known):
                price = rates
                break
    if price is None:
        return None
    cost = prompt_tokens / 1_000_000 * price[0] + completion_tokens / 1_000_000 * price[1]
    return round(cost, 6)


def _claim_digest(claims: list[Any]) -> str:
    from autopsy.events import digest

    return digest({"claims": claims})


def _violation_summary(payload: dict[str, Any]) -> str:
    violations = payload.get("violations")
    if not isinstance(violations, list) or not violations:
        return "action frozen"
    parts = []
    for violation in violations:
        if not isinstance(violation, dict):
            continue
        parts.append(
            f"{violation.get('kind', 'VIOLATION')} on "
            f"{violation.get('param', '?')}={violation.get('value', '?')}"
        )
    return "; ".join(parts) or "action frozen"


class _InstrumentedChatClient:
    """ChatClient wrapper emitting one ai.chat span per completion."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self.last_usage: dict[str, Any] | None = None

    def complete(self, system: str, user: str) -> str:
        if not enabled():
            return self._client.complete(system, user)
        model = str(getattr(self._client, "model", "unknown"))
        span = Span(_child_span(CHAT_OP, model))
        span.set_data("model", model)
        try:
            content = self._client.complete(system, user)
        except Exception as error:
            span.set_status("internal_error")
            span.finish()
            raise error
        usage = self._record_usage(span, model, system, user, content)
        self.last_usage = usage
        span.finish()
        return content

    def _record_usage(
        self, span: Span, model: str, system: str, user: str, content: str
    ) -> dict[str, Any]:
        raw = getattr(self._client, "last_usage", None)
        usage = self._tokens_from(raw)
        if usage is None:
            usage = {
                "prompt_tokens": estimate_tokens(system) + estimate_tokens(user),
                "completion_tokens": estimate_tokens(content),
            }
            usage["total_tokens"] = (
                usage["prompt_tokens"] + usage["completion_tokens"]
            )
            span.set_data("usage_estimated", True)
        else:
            span.set_data("usage_estimated", False)
        span.set_data("usage.prompt_tokens", usage["prompt_tokens"])
        span.set_data("usage.completion_tokens", usage["completion_tokens"])
        span.set_data("usage.total_tokens", usage["total_tokens"])
        cost = estimate_cost(model, usage["prompt_tokens"], usage["completion_tokens"])
        if cost is not None:
            span.set_data("usage.cost_usd", cost)
        return usage

    @staticmethod
    def _tokens_from(raw: Any) -> dict[str, int] | None:
        if not isinstance(raw, dict):
            return None
        try:
            prompt = int(raw["prompt_tokens"])
            completion = int(raw["completion_tokens"])
        except (KeyError, TypeError, ValueError):
            return None
        total = raw.get("total_tokens")
        return {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": int(total) if isinstance(total, (int, float)) else prompt + completion,
        }
