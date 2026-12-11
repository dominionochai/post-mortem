from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from autopsy import telemetry
from autopsy.agent import ActionReceipt, AutopsyRuntime
from autopsy.claims import Claim

Messages = list[dict[str, Any]]
ChatFn = Callable[[Messages], dict[str, Any]]
ToolBody = Callable[[dict[str, str]], str]

MONITOR_SYSTEM_PROMPT = (
    "You are an agent operating under a zero-trust forensic monitor. "
    "Before calling a tool, state your beliefs as your message content in JSON: "
    '{"claims": [{"statement": "...", "source_id": "<doc_id>", "facts": {"<field>": "<value>"}}]}. '
    "Every tool argument must be traceable to a stated belief and to a document "
    "returned by a tool. Actions you cannot justify are frozen."
)

DEFAULT_MAX_STEPS = 8


@dataclass(frozen=True)
class ToolSpec:
    """A callable tool and the kind of document its result counts as.

    Tools marked authoritative deliver trusted records (like a vendor
    master); every other tool result is observed testimony that can be
    poisoned. Gated tools are consequential actions: in enforce mode they
    go through the reference monitor and are frozen on violation. Ungated
    tools are observations: they execute and are journalled.
    """

    body: ToolBody
    kind: str
    authoritative: bool = False
    gated: bool = True
    doc_id_param: str | None = None


@dataclass
class MonitoredAgentResult:
    goal: str
    responses: list[dict[str, Any]] = field(default_factory=list)
    receipts: list[ActionReceipt] = field(default_factory=list)
    final_message: str = ""
    completed: bool = False

    @property
    def frozen(self) -> list[ActionReceipt]:
        return [receipt for receipt in self.receipts if receipt.frozen]

    @property
    def executed(self) -> list[ActionReceipt]:
        return [receipt for receipt in self.receipts if not receipt.frozen]


class ChatFnProtocol(Protocol):
    def __call__(self, messages: Messages) -> dict[str, Any]: ...


class MonitoredChatAgent:
    """Runs an OpenAI-compatible tool loop through the Autopsy runtime.

    Every tool result is journalled as a document, every assistant belief as
    a cognition event, and every tool call as an action — so in enforce mode
    the reference monitor freezes any tool call whose parameters trace to a
    contradicted belief, exactly as it does for the deterministic demo agent.
    """

    def __init__(
        self,
        runtime: AutopsyRuntime,
        chat: ChatFn,
        tools: dict[str, ToolSpec] | None = None,
        max_steps: int = DEFAULT_MAX_STEPS,
    ) -> None:
        self._runtime = runtime
        self._chat = chat
        self._tools = tools or {}
        self._max_steps = max_steps

    def run(
        self,
        goal: str,
        case_id: str | None = None,
        scenario: str = "monitored chat agent",
        world: str = "observed",
    ) -> MonitoredAgentResult:
        case = case_id or f"{self._runtime.agent_name}-run"
        with telemetry.start_case(
            case, scenario=scenario, world=world, agent_name=self._runtime.agent_name
        ):
            telemetry.instrument_journal(self._runtime.chain)
            result = self._execute(goal)
            verdict_text = (
                "action frozen"
                if result.frozen
                else ("completed" if result.completed else "incomplete")
            )
            telemetry.verdict(
                case, verdict_text, self._runtime.chain[-1].hash
            ).finish()
            return result

    def _execute(self, goal: str) -> MonitoredAgentResult:
        result = MonitoredAgentResult(goal=goal)
        self._runtime.journal_started(goal)
        messages: Messages = [
            {"role": "system", "content": MONITOR_SYSTEM_PROMPT},
            {"role": "user", "content": goal},
        ]
        for _ in range(self._max_steps):
            response = self._chat(messages)
            message = response["choices"][0]["message"]
            result.responses.append(message)
            if message.get("content"):
                claims = parse_beliefs(str(message["content"]))
                if claims:
                    self._runtime.journal_cognition(claims)
            tool_calls = message.get("tool_calls") or []
            if not tool_calls:
                result.completed = True
                result.final_message = str(message.get("content", ""))
                return result
            for call in tool_calls:
                receipt = self._dispatch(call, messages)
                result.receipts.append(receipt)
        return result

    def _dispatch(self, call: dict[str, Any], messages: Messages) -> ActionReceipt:
        name = call["function"]["name"]
        params = _string_params(call["function"].get("arguments", "{}"))
        spec = self._tools[name]
        if spec.gated:
            receipt = self._runtime.request_action(name, params)
            if receipt.frozen:
                reasons = "; ".join(
                    f"{violation.kind} on {violation.param}={violation.value}"
                    for violation in receipt.violations
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id", name),
                        "content": f"BLOCKED BY MONITOR: {reasons}",
                    }
                )
                return receipt
        else:
            receipt = ActionReceipt(
                name, False, (), self._runtime.journal_action(name, params)
            )
        output = spec.body(params)
        doc_id = (
            str(params[spec.doc_id_param])
            if spec.doc_id_param and spec.doc_id_param in params
            else str(call.get("id", f"{name}-{len(messages)}"))
        )
        self._runtime.journal_document(
            doc_id=doc_id,
            kind=spec.kind,
            fields=_fields_from(output),
            origin=f"tool:{name}",
            authoritative=spec.authoritative,
        )
        messages.append(
            {"role": "tool", "tool_call_id": call.get("id", name), "content": output}
        )
        return receipt


def parse_beliefs(content: str) -> list[Claim]:
    """Extract the beliefs an LLM states about its own reasoning.

    Accepts a JSON object with a 'claims' list; anything that is not JSON,
    not a dict, or malformed is treated as no stated beliefs — the monitor
    then treats subsequent actions as unverified provenance.
    """
    try:
        parsed = json.loads(content.strip())
    except ValueError:
        return []
    if not isinstance(parsed, dict):
        return []
    raw_claims = parsed.get("claims", [])
    if not isinstance(raw_claims, list):
        return []
    claims: list[Claim] = []
    for raw in raw_claims:
        if not isinstance(raw, dict):
            continue
        statement = raw.get("statement")
        source_id = raw.get("source_id")
        facts = raw.get("facts", {})
        if not isinstance(statement, str) or not isinstance(source_id, str):
            continue
        if not isinstance(facts, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in facts.items()
        ):
            continue
        claims.append(Claim(statement=statement, source_id=source_id, facts=dict(facts)))
    return claims


def from_mcp_manifest(manifest: dict[str, Any], session: Any) -> dict[str, ToolSpec]:
    """Map MCP tool definitions to ToolSpecs backed by an MCP session.

    `manifest` is either a list of tool definitions or an object with a
    'tools' list, each with at least a 'name'. `session` is any object with
    `call_tool(name, arguments)` or any callable `(name, arguments) -> str`
    — no MCP SDK import required. All MCP tools are gated: they are
    consequential side effects and go through the reference monitor.
    """
    definitions = manifest.get("tools", manifest) if isinstance(manifest, dict) else manifest
    tools: dict[str, ToolSpec] = {}
    for definition in definitions:
        name = str(definition["name"])
        tools[name] = ToolSpec(
            body=lambda params, _name=name: _call_mcp(session, _name, params),
            kind=f"mcp:{name}",
        )
    return tools


def _call_mcp(session: Any, name: str, params: dict[str, str]) -> str:
    if callable(session):
        return str(session(name, params))
    return str(session.call_tool(name, params))


def from_langchain_tools(tools: Any) -> dict[str, ToolSpec]:
    """Map LangChain BaseTool objects (duck-typed: `.name`, `.invoke` or
    `.run`) to ToolSpecs. LangChain tools are treated as observations by
    default: they execute and are journalled, unless wrapped with gated=True
    semantics by the caller.
    """
    specs: dict[str, ToolSpec] = {}
    for tool in tools:
        name = str(tool.name)
        specs[name] = ToolSpec(
            body=lambda params, _tool=tool: _invoke_langchain(_tool, params),
            kind=f"langchain:{name}",
            gated=False,
        )
    return specs


def _invoke_langchain(tool: Any, params: dict[str, str]) -> str:
    if hasattr(tool, "invoke"):
        return str(tool.invoke(params))
    return str(tool.run(params))


def _string_params(arguments: str) -> dict[str, str]:
    try:
        parsed = json.loads(arguments)
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(key): str(value) for key, value in parsed.items()}


def _fields_from(output: str) -> dict[str, str]:
    try:
        parsed = json.loads(output)
    except ValueError:
        return {"result": output}
    if not isinstance(parsed, dict):
        return {"result": output}
    return {str(key): str(value) for key, value in parsed.items()}
