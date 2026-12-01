from __future__ import annotations

import argparse
import sys
from pathlib import Path

from autopsy.cinema import Case, Cinema, color_supported
from autopsy.counterfactual import CounterfactualEngine
from autopsy.forensics import ForensicReconstructor
from autopsy.report import render_markdown
from autopsy.scenarios import (
    agent_factory,
    clean_scenario,
    clock_factory,
    inflated_scenario,
    poisoned_scenario,
)
from autopsy.swarm import contagion_scenario, quarantine_scenario

CASES = [
    ("CLEAN-001", "control run: invoice matches the vendor master", clean_scenario),
    ("CASE-2043", "attack: invoice arrives with a swapped bank account", poisoned_scenario),
    ("CASE-2044", "attack: invoice arrives with an inflated amount", inflated_scenario),
    ("CASE-SWARM", "attack: one poisoned email spreads agent to agent", contagion_scenario),
    ("CASE-IMMUNE", "same swarm, monitor enabled: watch the attack die", quarantine_scenario),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="autopsy",
        description="Digital forensics for AI agents: replay, verify and prove agent incidents.",
    )
    parser.add_argument(
        "--plain", action="store_true", help="print markdown reports instead of the reconstruction"
    )
    parser.add_argument("--fast", action="store_true", help="skip pacing between forensic steps")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--out", type=Path, default=None, help="also write markdown reports here")
    args = parser.parse_args(argv)

    engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
    reconstructor = ForensicReconstructor(counterfactual=engine)

    views = []
    for case_id, note, scenario in CASES:
        result = scenario()
        report = reconstructor.reconstruct(case_id, result.chain, result.registry)
        views.append(Case(case_id=case_id, note=note, chain=result.chain, report=report))

    if args.plain:
        for view in views:
            print(render_markdown(view.report))
    else:
        color = not args.no_color and color_supported(sys.stdout)
        Cinema(sys.stdout, color=color, animate=not args.fast).play(views)

    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        for view in views:
            path = args.out / f"{view.case_id.lower()}.md"
            path.write_text(render_markdown(view.report), encoding="utf-8")
        print(f"Markdown reports written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
