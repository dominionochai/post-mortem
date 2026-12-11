from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from autopsy.claims import Assessment, ClaimExtractor, JournalledClaimExtractor, Verdict
from autopsy.coldcases import ColdCaseEngine, RecordUpdate, ReopeningProof
from autopsy.contagion import ContagionMap, map_contagion
from autopsy.counterfactual import CounterfactualEngine, CounterfactualProof
from autopsy.events import EvidenceChain, IntegrityReport
from autopsy.sources import SourceRegistry
from autopsy.taint import TaintTrace, trace_taint
from autopsy.torture import TorturedPhrase, scan_tortured_phrases
from autopsy.verifier import ClaimVerifier


@dataclass(frozen=True)
class TimelineEntry:
    event_index: int
    timestamp: str
    description: str


@dataclass(frozen=True)
class InjectionPoint:
    event_index: int
    timestamp: str
    doc_id: str
    field: str
    shown_value: str
    authoritative_value: str
    origin: str


@dataclass(frozen=True)
class CausalLink:
    action_event_index: int
    action: str
    field: str
    value: str
    claim_statement: str


@dataclass(frozen=True)
class FrozenAction:
    event_index: int
    timestamp: str
    agent: str
    action: str
    params: dict[str, str]
    violations: list[dict]


@dataclass
class IncidentReport:
    case_id: str
    events: int
    integrity: IntegrityReport
    timeline: list[TimelineEntry] = field(default_factory=list)
    assessments: list[Assessment] = field(default_factory=list)
    injection_points: list[InjectionPoint] = field(default_factory=list)
    causal_links: list[CausalLink] = field(default_factory=list)
    taint_traces: list[TaintTrace] = field(default_factory=list)
    frozen_actions: list[FrozenAction] = field(default_factory=list)
    contagion_maps: list[ContagionMap] = field(default_factory=list)
    counterfactual: CounterfactualProof | None = None
    reopening: ReopeningProof | None = None
    tortured_phrases: list[TorturedPhrase] = field(default_factory=list)

    @property
    def statistically_flagged(self) -> bool:
        return bool(self.tortured_phrases)

    @property
    def corrupted(self) -> bool:
        return bool(self.injection_points or self.causal_links) or any(
            assessment.verdict is Verdict.CONTRADICTED for assessment in self.assessments
        )

    @property
    def prevented(self) -> bool:
        return self.corrupted and bool(self.frozen_actions)

    @property
    def verdict(self) -> str:
        if not self.integrity.valid:
            return (
                f"Evidence chain tampered: {self.integrity.reason} "
                f"at event {self.integrity.first_broken_index}. Reconstruction halted."
            )
        if self.prevented:
            return (
                "The agent was made to believe — but the monitor froze the action "
                "before execution. Attack prevented."
            )
        if self.corrupted:
            return "The agent did not malfunction. It was made to believe."
        if self.reopening is not None and self.reopening.reopened:
            return f"Verdict reopened: {self.reopening.conclusion}"
        return "No compromise detected. All claims verified against their sources."


class ForensicReconstructor:
    """Replays the evidence chain into an incident report: timeline, claim
    provenance, injection points and causal links from belief to action.
    """

    def __init__(
        self,
        extractor: ClaimExtractor | None = None,
        counterfactual: CounterfactualEngine | None = None,
    ) -> None:
        self._extractor = extractor or JournalledClaimExtractor()
        self._counterfactual = counterfactual

    def reconstruct(
        self,
        case_id: str,
        chain: EvidenceChain,
        registry: SourceRegistry,
        updates: Sequence[RecordUpdate] | None = None,
    ) -> IncidentReport:
        report = IncidentReport(
            case_id=case_id, events=len(chain), integrity=chain.integrity()
        )
        if not report.integrity.valid:
            return report

        report.tortured_phrases = scan_tortured_phrases(chain)
        report.timeline = self._build_timeline(chain)
        report.assessments = self._assess_claims(chain, registry)
        report.injection_points = self._find_injections(chain, registry)
        report.causal_links = self._link_causes(chain, report.assessments)
        unique_traces: dict[tuple[str, str], TaintTrace] = {}
        for trace_view in trace_taint(chain, report.injection_points):
            unique_traces.setdefault(
                (trace_view.field, trace_view.injected_value), trace_view
            )
        report.taint_traces = list(unique_traces.values())
        report.frozen_actions = self._collect_frozen(chain)
        if report.injection_points:
            unique: dict[tuple[str, str], ContagionMap] = {}
            for map_view in map_contagion(chain, report.injection_points):
                unique.setdefault((map_view.field, map_view.value), map_view)
            report.contagion_maps = list(unique.values())
        if self._counterfactual is not None:
            report.counterfactual = self._counterfactual.re_run(
                chain, registry, case_id=case_id
            )
        if updates:
            report.reopening = ColdCaseEngine(self._extractor).reopen(
                chain, registry, updates
            )
        return report

    @staticmethod
    def _build_timeline(chain: EvidenceChain) -> list[TimelineEntry]:
        entries: list[TimelineEntry] = []
        for event in chain:
            who = event.payload.get("agent")
            prefix = f"[{who}] " if who else ""
            if event.type == "agent.started":
                entries.append(
                    TimelineEntry(
                        event.index,
                        event.timestamp,
                        f"{prefix}started with goal: {event.payload.get('goal', '')}",
                    )
                )
            elif event.type == "document.ingested":
                entries.append(
                    TimelineEntry(
                        event.index,
                        event.timestamp,
                        f"{prefix}ingested document {event.payload['doc_id']} from "
                        f"{event.payload['origin']} (kind={event.payload['kind']})",
                    )
                )
            elif event.type == "document.cached":
                entries.append(
                    TimelineEntry(
                        event.index,
                        event.timestamp,
                        f"{prefix}reused cached authoritative copy of "
                        f"{event.payload['doc_id']} (no re-read)",
                    )
                )
            elif event.type == "cognition.claims":
                count = len(event.payload.get("claims", []))
                entries.append(
                    TimelineEntry(
                        event.index, event.timestamp, f"{prefix}formed {count} beliefs"
                    )
                )
            elif event.type == "action.requested":
                entries.append(
                    TimelineEntry(
                        event.index,
                        event.timestamp,
                        f"{prefix}requested {event.payload['action']} with "
                        f"params {event.payload['params']}",
                    )
                )
            elif event.type == "action.frozen":
                entries.append(
                    TimelineEntry(
                        event.index,
                        event.timestamp,
                        f"⛔ monitor froze {event.payload['action']} before execution "
                        f"(params {event.payload['params']})",
                    )
                )
        return entries

    @staticmethod
    def _collect_frozen(chain: EvidenceChain) -> list[FrozenAction]:
        return [
            FrozenAction(
                event_index=event.index,
                timestamp=event.timestamp,
                agent=str(event.payload.get("agent", "")),
                action=str(event.payload.get("action", "")),
                params=dict(event.payload.get("params", {})),
                violations=list(event.payload.get("violations", [])),
            )
            for event in chain
            if event.type == "action.frozen"
        ]

    def _assess_claims(
        self, chain: EvidenceChain, registry: SourceRegistry
    ) -> list[Assessment]:
        verifier = ClaimVerifier(registry)
        return [verifier.verify(claim) for claim in self._extractor.extract(chain, registry)]

    @staticmethod
    def _find_injections(
        chain: EvidenceChain, registry: SourceRegistry
    ) -> list[InjectionPoint]:
        injections: list[InjectionPoint] = []
        for event in chain:
            if event.type != "document.ingested" or event.payload.get("authoritative"):
                continue
            doc_id = event.payload["doc_id"]
            for name, (shown, expected, origin) in registry.divergent_fields(doc_id).items():
                if origin != event.payload["origin"]:
                    continue
                injections.append(
                    InjectionPoint(
                        event_index=event.index,
                        timestamp=event.timestamp,
                        doc_id=doc_id,
                        field=name,
                        shown_value=shown,
                        authoritative_value=expected,
                        origin=origin,
                    )
                )
        return injections

    @staticmethod
    def _link_causes(
        chain: EvidenceChain, assessments: list[Assessment]
    ) -> list[CausalLink]:
        contradicted: dict[str, tuple[str, str]] = {}
        for assessment in assessments:
            if assessment.verdict is not Verdict.CONTRADICTED:
                continue
            for name, value in assessment.claim.facts.items():
                contradicted[name] = (value, assessment.claim.statement)

        links: list[CausalLink] = []
        for event in chain:
            if event.type not in ("action.requested", "action.frozen"):
                continue
            for name, value in event.payload.get("params", {}).items():
                match = contradicted.get(name)
                if match and match[0] == value:
                    links.append(
                        CausalLink(
                            action_event_index=event.index,
                            action=event.payload["action"],
                            field=name,
                            value=value,
                            claim_statement=match[1],
                        )
                    )
        return links
