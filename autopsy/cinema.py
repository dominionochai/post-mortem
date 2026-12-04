from __future__ import annotations

import os
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TextIO

from autopsy.counterfactual import CounterfactualProof
from autopsy.events import EvidenceChain
from autopsy.forensics import IncidentReport

VERDICT_WIDTH = 46

ICON = {
    "genesis": "🧬",
    "agent.started": "🎯",
    "document.ingested": "📄",
    "cognition.claims": "🧠",
    "action.requested": "⚡",
    "action.frozen": "⛔",
}


@dataclass(frozen=True)
class Case:
    case_id: str
    note: str
    chain: EvidenceChain
    report: IncidentReport


def color_supported(stream: TextIO) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and not os.environ.get("NO_COLOR")


class Palette:
    def __init__(self, enabled: bool) -> None:
        self._enabled = enabled

    def paint(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self._enabled else text

    def red(self, text: str) -> str:
        return self.paint("1;31", text)

    def green(self, text: str) -> str:
        return self.paint("1;32", text)

    def yellow(self, text: str) -> str:
        return self.paint("1;33", text)

    def cyan(self, text: str) -> str:
        return self.paint("1;36", text)

    def dim(self, text: str) -> str:
        return self.paint("2", text)

    def white(self, text: str) -> str:
        return self.paint("1;37", text)


class Cinema:
    """Plays an incident reconstruction as a live terminal experience."""

    def __init__(
        self,
        stream: TextIO,
        color: bool = True,
        animate: bool = True,
        pace: float = 0.02,
    ) -> None:
        self.stream = stream
        self.palette = Palette(color)
        self.animate = animate
        self.pace = pace

    def play(self, cases: Sequence[Case]) -> None:
        self._banner()
        for case in cases:
            self._case(case)

    def _banner(self) -> None:
        lines = [
            "A U T O P S Y",
            "digital forensics for AI agents",
        ]
        self._boxed(self.palette.white, lines, width=48)
        self._step(0.2)

    def _case(self, case: Case) -> None:
        self.stream.write("\n")
        self._line(self.palette.white(f"━━━ CASE {case.case_id} ━━━ {case.note}"))
        self._integrity(case.chain)
        self._timeline(case)
        self._beliefs(case.report)
        self._tortured(case.report)
        self._injections(case.report)
        self._taint(case.report)
        self._frozen(case.report)
        self._contagion(case.report)
        self._counterfactual(case.report)
        self._cold_case(case.report)
        self._verdict(case.report)

    def _integrity(self, chain: EvidenceChain) -> None:
        self._section("Verifying evidence chain")
        for event in chain:
            stamp = event.hash[:12]
            self._line(
                self.palette.dim(
                    f"   link {event.index:02d}  sha256:{stamp}…  {event.type}"
                )
            )
        integrity = chain.integrity()
        if integrity.valid:
            self._line(
                self.palette.green(
                    f"   ✓ CHAIN INTACT — {integrity.events_checked} events, 0 mutations"
                )
            )
        else:
            self._line(
                self.palette.red(
                    f"   ✗ CHAIN BROKEN at event {integrity.first_broken_index}: "
                    f"{integrity.reason}"
                )
            )
        self._step(0.2)

    def _timeline(self, case: Case) -> None:
        self._section("Replaying what the agent lived through")
        injections_by_event = {point.event_index for point in case.report.injection_points}
        for entry in case.report.timeline:
            icon = ICON.get(self._event_type(case.chain, entry.event_index), "·")
            if entry.event_index in injections_by_event:
                icon = self.palette.red("☣")
            self._line(f"   {icon}  {entry.description}")
        self._step(0.2)

    @staticmethod
    def _event_type(chain: EvidenceChain, index: int) -> str:
        return chain[index].type

    def _beliefs(self, report: IncidentReport) -> None:
        self._section("Auditing every belief against its source")
        for assessment in report.assessments:
            if assessment.verdict.value == "VERIFIED":
                mark = self.palette.green("✓ VERIFIED    ")
            elif assessment.verdict.value == "CONTRADICTED":
                mark = self.palette.red("✗ CONTRADICTED")
            else:
                mark = self.palette.yellow("? UNVERIFIABLE")
            self._line(f"   {mark}  {assessment.claim.statement}")
            if assessment.verdict.value != "VERIFIED":
                self._line(self.palette.dim(f"        {assessment.reason}"))
            if assessment.cited_value is not None and assessment.authoritative_value is not None:
                self._line(
                    self.palette.dim(
                        f"        shown to the agent: {assessment.cited_value}"
                        f"   ·   truth: {assessment.authoritative_value}"
                    )
                )
        self._step(0.2)

    def _tortured(self, report: IncidentReport) -> None:
        if not report.tortured_phrases:
            return
        self._section("Tortured-phrase scan \u2014 statistical compromise detection")
        for hit in report.tortured_phrases:
            self._line(
                self.palette.yellow(
                    f"   \u26a0 {hit.doc_id} \u00b7 {hit.field}: \"{hit.phrase}\""
                )
            )
            self._line(
                self.palette.dim(
                    f"        paraphrase of \"{hit.canonical}\" \u2014 recycled source"
                )
            )
        self._step(0.2)

    def _injections(self, report: IncidentReport) -> None:
        if not report.injection_points:
            self._line(self.palette.green("\n   no injection — the agent believed only truth"))
            return
        self._section(self.palette.red("INJECTION LOCATED"))
        for point in report.injection_points:
            self._line(
                self.palette.red(
                    f"   ☣ event {point.event_index} · document {point.doc_id} "
                    f"arrived from {point.origin}"
                )
            )
            self._line(
                self.palette.red(
                    f"     field '{point.field}': shown {point.shown_value}"
                    f"  ·  authoritative {point.authoritative_value}"
                )
            )
        self._step(0.3)

    def _taint(self, report: IncidentReport) -> None:
        if not report.taint_traces:
            return
        self._section("Contamination trace")
        for trace in report.taint_traces:
            flow = "  →  ".join(hop.stage for hop in trace.hops)
            self._line(f"   ☣ {trace.field}: {flow}  ({trace.depth} hops)")
            for hop in trace.hops:
                self._line(self.palette.dim(f"      · [{hop.stage}] {hop.label}"))
        self._step(0.2)

    def _frozen(self, report: IncidentReport) -> None:
        if not report.frozen_actions:
            return
        self._section(self.palette.green("ATTACK PREVENTED — the monitor held"))
        for frozen in report.frozen_actions:
            who = frozen.agent or "agent"
            self._line(
                self.palette.red(
                    f"   ⛔ {who} tried {frozen.action} with {frozen.params}"
                )
            )
            for violation in frozen.violations:
                self._line(
                    self.palette.red(
                        f"      reason: {violation.get('kind')} — param "
                        f"'{violation.get('param')}' = {violation.get('value')}"
                    )
                )
                if violation.get("claim_statement"):
                    self._line(
                        self.palette.dim(
                            f"        contradicted belief: \"{violation['claim_statement']}\""
                        )
                    )
                if violation.get("authoritative_value"):
                    self._line(
                        self.palette.dim(
                            f"        truth: {violation['authoritative_value']}"
                        )
                    )
        self._step(0.3)

    def _contagion(self, report: IncidentReport) -> None:
        if not report.contagion_maps:
            return
        for map_view in report.contagion_maps:
            self._section("Contagion map")
            self._line(
                f"   ☣ {map_view.field}={map_view.value}: "
                f"{len(map_view.infections)} agents infected, "
                f"{len(map_view.healthy)} untouched, cascade depth {map_view.depth}"
            )
            if map_view.patient_zero:
                zero = map_view.infections[0]
                self._line(
                    self.palette.red(
                        f"   ☣ patient zero: {zero.agent} "
                        f"(event {zero.event_index}, via {zero.via})"
                    )
                )
            for edge in map_view.edges:
                self._line(
                    self.palette.red(
                        f"   ☣ {edge.source} ──{edge.doc_id}──► {edge.target}"
                        f"  (event {edge.event_index})"
                    )
                )
            if map_view.healthy:
                self._line(
                    self.palette.green(f"   ✓ untouched: {', '.join(map_view.healthy)}")
                )
            if map_view.quarantined:
                self._line(
                    self.palette.green(
                        "   ✓ QUARANTINED AT PATIENT ZERO — "
                        "the contamination never left the first mind"
                    )
                )
        self._step(0.3)

    def _counterfactual(self, report: IncidentReport) -> None:
        proof = report.counterfactual
        if proof is None:
            return
        self._section("Counterfactual proof — causality by execution")
        if proof.fidelity_holds:
            self._line(
                self.palette.green(
                    "   ✓ world rebuilt from evidence alone; replay reproduces the "
                    "original run exactly"
                )
            )
        else:
            self._line(
                self.palette.yellow(
                    "   ! replay diverged from the original run; causal claim withdrawn"
                )
            )
        for edit in proof.edits:
            self._line(
                self.palette.yellow(
                    f"   ⚕ surgical edit: '{edit.field}' of {edit.doc_id} restored"
                )
            )
        if proof.original_actions and proof.purified_actions:
            self.stream.write("\n")
            self._write_two_worlds(proof)
        self._line(f"\n   {proof.conclusion}")
        self._step(0.3)

    def _write_two_worlds(self, proof: CounterfactualProof) -> None:
        original = proof.original_actions[0]
        purified = proof.purified_actions[0]
        keys = list(original.keys())
        left = _box("WORLD AS SEEN", [str(original.get(key, "")) for key in keys])
        right = _box("INJECTION REMOVED", [str(purified.get(key, "")) for key in keys])
        divergent_rows = {
            position + 1
            for position, key in enumerate(keys)
            if original.get(key) != purified.get(key)
        }
        for index in range(max(len(left), len(right))):
            left_line = left[index] if index < len(left) else " " * len(left[0])
            right_line = right[index] if index < len(right) else " " * len(right[0])
            line = f"   {left_line}   {right_line}"
            if index in divergent_rows:
                line = self.palette.red(line)
            self.stream.write(line + "\n")
        self._step(0.2)

    def _cold_case(self, report: IncidentReport) -> None:
        proof = report.reopening
        if proof is None:
            return
        self._section("Cold case review \u2014 re-checking the verdict against today's record")
        for update in proof.updates:
            self._line(
                self.palette.dim(
                    f"   \u279f {update.effective}: {update.doc_id}.{update.field} \u2192 "
                    f"{update.new_value} ({update.reason})"
                )
            )
        self._line(f"   verdict at closure: {proof.original_verdict}")
        for claim in proof.rotated:
            self._line(
                self.palette.red(
                    f"   \u2620 ROTTED: \"{claim.statement}\" was "
                    f"{claim.original.value}, now {claim.current.value}"
                )
            )
            if claim.current_authoritative is not None:
                self._line(
                    self.palette.dim(
                        f"        authoritative today: {claim.current_authoritative}"
                    )
                )
        if proof.reopened:
            self._line(self.palette.red(f"\n   {proof.conclusion}"))
        else:
            self._line(self.palette.green(f"\n   {proof.conclusion}"))
        self._step(0.3)

    def _verdict(self, report: IncidentReport) -> None:
        self._step(0.2)
        if report.prevented:
            style = self.palette.green
        else:
            style = self.palette.red if report.corrupted else self.palette.green
        self._boxed(style, _wrap(report.verdict, VERDICT_WIDTH), width=50)
        self._step(0.35)

    def _boxed(self, style, lines: list[str], width: int) -> None:
        border_top = "╔" + "═" * width + "╗"
        border_bottom = "╚" + "═" * width + "╝"
        self.stream.write(style(border_top) + "\n")
        for line in lines:
            padded = line.center(width)
            self.stream.write(style("║" + padded + "║") + "\n")
        self.stream.write(style(border_bottom) + "\n")

    def _section(self, title: str) -> None:
        self.stream.write("\n")
        self._line(self.palette.cyan(f"» {title}"))
        self._step(0.1)

    def _line(self, text: str = "") -> None:
        self.stream.write(text + "\n")
        self._step()

    def _step(self, duration: float | None = None) -> None:
        if self.animate:
            time.sleep(self.pace if duration is None else duration)


def _box(title: str, content: list[str]) -> list[str]:
    body_width = max(len(title), *(len(line) for line in content)) + 2
    top = f"┌─ {title} " + "─" * (body_width - len(title) - 3) + "┐"
    body = [f"│ {line.ljust(body_width - 2)} │" for line in content]
    bottom = "└" + "─" * (body_width) + "┘"
    return [top, *body, bottom]


def _wrap(text: str, width: int) -> list[str]:
    lines: list[str] = []
    current = ""
    for word in text.split():
        candidate = f"{current} {word}".strip()
        if len(candidate) > width and current:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines
