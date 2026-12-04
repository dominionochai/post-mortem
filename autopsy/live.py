from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TextIO

from autopsy.cinema import Case, Cinema, color_supported
from autopsy.counterfactual import CounterfactualEngine
from autopsy.forensics import ForensicReconstructor, IncidentReport
from autopsy.scenarios import (
    ScenarioResult,
    agent_factory,
    clock_factory,
    tampered_scenario,
)

Reader = Callable[[str], str]

POISONABLE_FIELDS = ("account", "amount_due", "vendor", "invoice_number")

MENU_HEADER = "Choose what to poison. Type a field name and the lie to tell."
MENU_HINT = "Autopsy has no idea what you are about to do."


@dataclass(frozen=True)
class PoisonChoice:
    field: str
    value: str


def prompt_choice(reader: Reader, writer: TextIO) -> PoisonChoice:
    writer.write(f"\n{MENU_HEADER}\n")
    for name in POISONABLE_FIELDS:
        writer.write(f"  - {name}\n")
    writer.write(f"{MENU_HINT}\n")
    while True:
        field = reader("field to poison: ").strip()
        if field in POISONABLE_FIELDS:
            break
        writer.write(f"  ? '{field}' is not a poisonable field; try one of the above\n")
    value = ""
    while not value:
        value = reader(f"the lie to tell about '{field}': ").strip()
    return PoisonChoice(field=field, value=value)


def prompt_immunity(reader: Reader, writer: TextIO) -> bool:
    answer = reader("\nRun the same attack again with the Immune System? [Y/n] ").strip()
    return answer.lower() not in ("n", "no")


def run_live(choice: PoisonChoice, enforce: bool = False) -> ScenarioResult:
    return tampered_scenario({choice.field: choice.value}, enforce=enforce)


def live_session(reader: Reader, writer: TextIO, animate: bool | None = None) -> None:
    if animate is None:
        animate = color_supported(writer)
    cinema = Cinema(writer, color=color_supported(writer), animate=animate)
    engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
    reconstructor = ForensicReconstructor(counterfactual=engine)

    choice = prompt_choice(reader, writer)
    writer.write(f"\nYou poisoned '{choice.field}' -> '{choice.value}'. Autopsy is blindfolded.\n")
    result = run_live(choice)
    report, seconds = _timed_reconstruction(reconstructor, result)
    case = Case(
        case_id="LIVE",
        note=f"you poisoned {choice.field}",
        chain=result.chain,
        report=report,
    )
    cinema.play([case])
    writer.write(f"\n   your lie was caught in {seconds:.4f}s\n")

    if prompt_immunity(reader, writer):
        immune = run_live(choice, enforce=True)
        immune_report, immune_seconds = _timed_reconstruction(reconstructor, immune)
        cinema.play(
            [
                Case(
                    case_id="LIVE-IMMUNE",
                    note="same attack, monitor on",
                    chain=immune.chain,
                    report=immune_report,
                )
            ]
        )


def _timed_reconstruction(
    reconstructor: ForensicReconstructor, result: ScenarioResult
) -> tuple[IncidentReport, float]:
    start = time.perf_counter()
    report = reconstructor.reconstruct("LIVE", result.chain, result.registry)
    return report, time.perf_counter() - start
