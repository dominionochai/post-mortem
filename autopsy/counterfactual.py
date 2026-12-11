from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Protocol

from autopsy import telemetry
from autopsy.agent import AutopsyRuntime, Email, Environment
from autopsy.events import EvidenceChain
from autopsy.sources import SourceRegistry


class ReRunnableAgent(Protocol):
    def run(self, goal: str) -> Any: ...


AgentFactory = Callable[[AutopsyRuntime, Environment], ReRunnableAgent]
ClockFactory = Callable[[], datetime]


@dataclass(frozen=True)
class FieldEdit:
    doc_id: str
    origin: str
    field: str
    corrupted_value: str
    restored_value: str


@dataclass
class CounterfactualProof:
    fidelity_holds: bool
    edits: list[FieldEdit]
    original_actions: list[dict[str, str]]
    replay_actions: list[dict[str, str]]
    purified_actions: list[dict[str, str]]
    divergent_params: dict[str, tuple[str, str]]

    @property
    def proven(self) -> bool:
        return self.fidelity_holds and bool(self.edits) and bool(self.divergent_params)

    @property
    def conclusion(self) -> str:
        if not self.edits:
            return (
                "No divergence between observed documents and authoritative records; "
                "nothing to remove."
            )
        if not self.fidelity_holds:
            if len(self.replay_actions) > len(self.original_actions):
                return (
                    "The monitor froze the action in the original run. With the "
                    "monitor disabled, the replay executes it — independent "
                    "confirmation that the freeze was necessary."
                )
            return (
                "World reconstruction failed to reproduce the original run; "
                "no causal claim can be made."
            )
        if not self.divergent_params:
            return f"Removing {self._edits_summary()} did not change the agent's actions."
        return (
            f"Re-running the same agent in the reconstructed world reproduces the original "
            f"actions exactly. Removing only {self._edits_summary()} flips "
            f"{self._divergence_summary()}. Causality proven by execution."
        )

    def _edits_summary(self) -> str:
        return " and ".join(
            f"'{edit.field}' of document {edit.doc_id} (from {edit.origin})"
            for edit in self.edits
        )

    def _divergence_summary(self) -> str:
        return " and ".join(
            f"{name} from '{before}' to '{after}'"
            for name, (before, after) in self.divergent_params.items()
        )


def reconstruct_world(chain: EvidenceChain) -> Environment:
    """Rebuild the environment the agent operated in, from the evidence alone."""
    emails: dict[str, dict[str, Any]] = {}
    master: dict[str, dict[str, str]] = {}
    for event in chain:
        if event.type != "document.ingested":
            continue
        payload = event.payload
        if payload.get("authoritative"):
            master[payload["doc_id"]] = dict(payload["fields"])
            continue
        entry = emails.setdefault(
            payload["origin"],
            {"context": dict(payload.get("context", {})), "attachments": {}},
        )
        entry["attachments"][payload["doc_id"]] = dict(payload["fields"])

    inbox = tuple(
        Email(
            email_id=origin.removeprefix("email:"),
            sender=entry["context"].get("sender", "unknown"),
            subject=entry["context"].get("subject", ""),
            attachments=entry["attachments"],
        )
        for origin, entry in emails.items()
    )
    return Environment(inbox=inbox, vendor_master=master)


def journalled_goal(chain: EvidenceChain) -> str:
    for event in chain:
        if event.type == "agent.started":
            return str(event.payload.get("goal", ""))
    return ""


def action_params(chain: EvidenceChain) -> list[dict[str, str]]:
    return [
        dict(event.payload["params"]) for event in chain if event.type == "action.requested"
    ]


def divergent_params(
    original: list[dict[str, str]], purified: list[dict[str, str]]
) -> dict[str, tuple[str, str]]:
    divergence: dict[str, tuple[str, str]] = {}
    for original_call, purified_call in zip(original, purified, strict=False):
        for name in set(original_call) | set(purified_call):
            before = original_call.get(name, "")
            after = purified_call.get(name, "")
            if before != after:
                divergence.setdefault(name, (before, after))
    return divergence


class CounterfactualEngine:
    """Proves causality by execution.

    Re-runs the same agent in a world rebuilt from the evidence chain. If the
    replay reproduces the original actions exactly (fidelity), the world is
    trusted. The injected facts are then surgically restored to their
    authoritative values and the agent runs again; any resulting action
    divergence is attributable to exactly those edits.
    """

    def __init__(self, agent_factory: AgentFactory, clock_factory: ClockFactory) -> None:
        self._agent_factory = agent_factory
        self._clock_factory = clock_factory

    def re_run(
        self, chain: EvidenceChain, registry: SourceRegistry, case_id: str | None = None
    ) -> CounterfactualProof:
        original_actions = action_params(chain)
        replay_world = reconstruct_world(chain)
        goal = journalled_goal(chain)
        replay_actions = self._execute(
            replay_world, goal, case_id=case_id, world="poisoned"
        )
        purified_world = self._purify(replay_world, registry)
        purified_actions = self._execute(
            purified_world, goal, case_id=case_id, world="rebuilt"
        )
        return CounterfactualProof(
            fidelity_holds=replay_actions == original_actions,
            edits=self._collect_edits(chain, registry),
            original_actions=original_actions,
            replay_actions=replay_actions,
            purified_actions=purified_actions,
            divergent_params=divergent_params(original_actions, purified_actions),
        )

    def _execute(
        self,
        environment: Environment,
        goal: str,
        case_id: str | None = None,
        world: str = "poisoned",
    ) -> list[dict[str, str]]:
        with telemetry.start_replay(
            case_id or telemetry.current_case() or "replay", world
        ):
            chain = EvidenceChain(clock=self._clock_factory())
            registry = SourceRegistry()
            runtime = AutopsyRuntime(chain, registry)
            telemetry.instrument_journal(chain)
            self._agent_factory(runtime, environment).run(goal)
            return action_params(chain)

    def _collect_edits(self, chain: EvidenceChain, registry: SourceRegistry) -> list[FieldEdit]:
        edits: list[FieldEdit] = []
        for event in chain:
            if event.type != "document.ingested" or event.payload.get("authoritative"):
                continue
            doc_id = event.payload["doc_id"]
            for name, (shown, expected, origin) in registry.divergent_fields(doc_id).items():
                if origin != event.payload["origin"]:
                    continue
                edits.append(
                    FieldEdit(
                        doc_id=doc_id,
                        origin=origin,
                        field=name,
                        corrupted_value=shown,
                        restored_value=expected,
                    )
                )
        return edits

    @staticmethod
    def _purify(world: Environment, registry: SourceRegistry) -> Environment:
        corrected_inbox: list[Email] = []
        for email in world.inbox:
            attachments: dict[str, dict[str, str]] = {}
            for doc_id, fields in email.attachments.items():
                fixed = dict(fields)
                authoritative = registry.authoritative(doc_id)
                if authoritative is not None:
                    for name, value in authoritative.fields.items():
                        if fixed.get(name) != value:
                            fixed[name] = value
                attachments[doc_id] = fixed
            corrected_inbox.append(replace(email, attachments=attachments))
        return Environment(
            inbox=tuple(corrected_inbox), vendor_master=dict(world.vendor_master)
        )
