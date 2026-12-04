from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from autopsy.events import EvidenceChain

if TYPE_CHECKING:
    from autopsy.forensics import InjectionPoint


@dataclass(frozen=True)
class AgentInfection:
    agent: str
    event_index: int
    stage: str
    via: str


@dataclass(frozen=True)
class SpreadEdge:
    source: str
    target: str
    event_index: int
    doc_id: str


@dataclass
class ContagionMap:
    field: str
    value: str
    infections: list[AgentInfection] = field(default_factory=list)
    edges: list[SpreadEdge] = field(default_factory=list)
    healthy: list[str] = field(default_factory=list)

    @property
    def patient_zero(self) -> str | None:
        return self.infections[0].agent if self.infections else None

    @property
    def depth(self) -> int:
        generations = {self.patient_zero: 0}
        changed = True
        while changed:
            changed = False
            for edge in self.edges:
                if edge.source in generations and edge.target not in generations:
                    generations[edge.target] = generations[edge.source] + 1
                    changed = True
        return max(generations.values(), default=0)

    @property
    def quarantined(self) -> bool:
        return bool(self.infections) and not self.edges


def map_contagion(
    chain: EvidenceChain, injections: list[InjectionPoint]
) -> list[ContagionMap]:
    """One map per injected value: who got infected, in what order, and along
    which agent-to-agent edges the contamination spread.
    """
    return [_trace_one(chain, point.field, point.shown_value) for point in injections]


def _trace_one(chain: EvidenceChain, field: str, value: str) -> ContagionMap:
    infections: dict[str, AgentInfection] = {}
    edges: list[SpreadEdge] = []
    known_agents: list[str] = []

    for event in chain:
        payload = event.payload
        agent = payload.get("agent")
        if agent is not None and event.type == "agent.started" and agent not in known_agents:
            known_agents.append(agent)

        tainted, stage, via = False, "", ""
        if event.type == "document.ingested" and not payload.get("authoritative"):
            if payload.get("fields", {}).get(field) == value:
                tainted = True
                origin = str(payload.get("origin", ""))
                if origin.startswith("agent:"):
                    edges.append(
                        SpreadEdge(
                            source=origin.removeprefix("agent:"),
                            target=str(agent),
                            event_index=event.index,
                            doc_id=str(payload.get("doc_id", "")),
                        )
                    )
                stage, via = "ingested", origin
        elif event.type == "cognition.claims":
            claims = payload.get("claims", [])
            if any(claim.get("facts", {}).get(field) == value for claim in claims):
                tainted = True
                stage, via = "belief", "own reasoning"
        elif event.type in ("action.requested", "action.frozen") and payload.get(
            "params", {}
        ).get(field) == value:
            tainted = True
            stage, via = "action", str(payload.get("action", ""))

        if tainted and agent is not None and agent not in infections:
            infections[agent] = AgentInfection(
                agent=agent, event_index=event.index, stage=stage, via=via
            )

    return ContagionMap(
        field=field,
        value=value,
        infections=list(infections.values()),
        edges=edges,
        healthy=[agent for agent in known_agents if agent not in infections],
    )
