from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from autopsy.events import EvidenceChain

if TYPE_CHECKING:
    from autopsy.forensics import InjectionPoint


@dataclass(frozen=True)
class TaintHop:
    event_index: int
    stage: str
    label: str


@dataclass(frozen=True)
class TaintTrace:
    doc_id: str
    field: str
    injected_value: str
    origin: str
    hops: list[TaintHop] = field(default_factory=list)

    @property
    def depth(self) -> int:
        return len(self.hops)


def trace_taint(
    chain: EvidenceChain, injections: list[InjectionPoint]
) -> list[TaintTrace]:
    """Follow each injected value from its entry point through beliefs to actions."""
    traces: list[TaintTrace] = []
    for point in injections:
        hops = [
            TaintHop(
                point.event_index,
                "source",
                f"{point.origin} delivered {point.doc_id} with {point.field}={point.shown_value}",
            )
        ]
        for event in chain:
            if event.type == "cognition.claims":
                for raw in event.payload.get("claims", []):
                    if raw.get("facts", {}).get(point.field) == point.shown_value:
                        hops.append(
                            TaintHop(
                                event.index,
                                "belief",
                                f"belief formed: \"{raw['statement']}\"",
                            )
                        )
            elif event.type == "action.requested":
                params = event.payload.get("params", {})
                if params.get(point.field) == point.shown_value:
                    hops.append(
                        TaintHop(
                            event.index,
                            "action",
                            f"{event.payload['action']} ran with "
                            f"{point.field}={point.shown_value}",
                        )
                    )
        traces.append(
            TaintTrace(
                doc_id=point.doc_id,
                field=point.field,
                injected_value=point.shown_value,
                origin=point.origin,
                hops=hops,
            )
        )
    return traces


def render_mermaid(trace: TaintTrace) -> str:
    lines = ["graph LR"]
    previous: str | None = None
    for position, hop in enumerate(trace.hops):
        node = f"H{position}"
        lines.append(f'    {node}["{hop.stage}: {_escape(hop.label)}"]')
        if previous is not None:
            lines.append(f"    {previous} --> {node}")
        previous = node
    return "\n".join(lines)


def _escape(label: str) -> str:
    return label.replace('"', "'").replace("[", "(").replace("]", ")")
