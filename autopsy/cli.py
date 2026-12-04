from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from autopsy.cinema import Case, Cinema, color_supported
from autopsy.counterfactual import CounterfactualEngine
from autopsy.forensics import ForensicReconstructor
from autopsy.html_report import CasePage, render_html, render_index
from autopsy.live import POISONABLE_FIELDS, PoisonChoice, live_session, run_live
from autopsy.llm import extractor_from_env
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

REQUIRED_LLM_ENV = ("AUTOPSY_LLM_BASE_URL", "AUTOPSY_LLM_MODEL")


def build_cases(
    reconstructor: ForensicReconstructor,
) -> list[Case]:
    views = []
    for case_id, note, scenario in CASES:
        result = scenario()
        report = reconstructor.reconstruct(case_id, result.chain, result.registry)
        views.append(Case(case_id=case_id, note=note, chain=result.chain, report=report))
    return views


def write_html(views: list[Case], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    pages = [
        CasePage(
            case_id=view.case_id,
            html=render_html(view.report, view.chain),
            verdict=view.report.verdict,
            corrupted=view.report.corrupted,
        )
        for view in views
    ]
    for page in pages:
        (out_dir / f"{page.case_id.lower()}.html").write_text(page.html, encoding="utf-8")
    (out_dir / "index.html").write_text(render_index(pages), encoding="utf-8")
    print(f"HTML reports written to {out_dir}")


def parse_poison(spec: str) -> PoisonChoice:
    field, separator, value = spec.partition("=")
    if not separator or not value or field not in POISONABLE_FIELDS:
        raise ValueError(
            "expected FIELD=VALUE with FIELD one of " + ", ".join(POISONABLE_FIELDS)
        )
    return PoisonChoice(field=field, value=value)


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
    parser.add_argument("--html", type=Path, default=None, help="also write HTML reports here")
    parser.add_argument(
        "--llm",
        action="store_true",
        help="extract claims with an LLM (OpenAI-compatible API; configure "
        "AUTOPSY_LLM_BASE_URL, AUTOPSY_LLM_MODEL and optionally AUTOPSY_LLM_API_KEY)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="interactive: you choose what to poison, Autopsy catches you",
    )
    parser.add_argument(
        "--poison",
        metavar="FIELD=VALUE",
        default=None,
        help="non-interactive live mode: poison one field and watch the forensics",
    )
    args = parser.parse_args(argv)

    if args.live:
        live_session(input, sys.stdout, animate=not args.fast)
        return 0

    if args.poison is not None:
        try:
            choice = parse_poison(args.poison)
        except ValueError as error:
            parser.error(str(error))
        result = run_live(choice)
        engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
        reconstructor = ForensicReconstructor(counterfactual=engine)
        report = reconstructor.reconstruct("LIVE", result.chain, result.registry)
        case = Case(
            case_id="LIVE",
            note=f"you poisoned {choice.field}",
            chain=result.chain,
            report=report,
        )
        views = [case]
    else:
        extractor = None
        if args.llm:
            missing = [name for name in REQUIRED_LLM_ENV if not os.environ.get(name)]
            if missing:
                parser.error(
                    "--llm requires " + ", ".join(missing) + " in the environment"
                )
            extractor = extractor_from_env(
                base_url=os.environ["AUTOPSY_LLM_BASE_URL"],
                model=os.environ["AUTOPSY_LLM_MODEL"],
                api_key=os.environ.get("AUTOPSY_LLM_API_KEY", ""),
            )
        engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
        reconstructor = ForensicReconstructor(extractor=extractor, counterfactual=engine)
        views = build_cases(reconstructor)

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

    if args.html is not None:
        write_html(views, args.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
