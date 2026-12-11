from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from autopsy import telemetry
from autopsy.attest import (
    DEFAULT_KEY_ENV,
    FALLBACK_KEY,
    export_attestation,
    verify_file,
)
from autopsy.cast import RecordingStream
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
    cold_case_scenario,
    inflated_scenario,
    poisoned_scenario,
    tortured_scenario,
)
from autopsy.swarm import contagion_scenario, quarantine_scenario

CASES = [
    ("CLEAN-001", "control run: invoice matches the vendor master", clean_scenario),
    ("CASE-2043", "attack: invoice arrives with a swapped bank account", poisoned_scenario),
    ("CASE-2044", "attack: invoice arrives with an inflated amount", inflated_scenario),
    ("CASE-SWARM", "attack: one poisoned email spreads agent to agent", contagion_scenario),
    ("CASE-IMMUNE", "same swarm, monitor enabled: watch the attack die", quarantine_scenario),
    (
        "CASE-COLD-001",
        "cold case: the 2024 file, re-checked against the 2025 record",
        cold_case_scenario,
    ),
    (
        "CASE-2055",
        "attack: the fraud email paraphrases stock phrases to slip past filters",
        tortured_scenario,
    ),
]

REQUIRED_LLM_ENV = ("AUTOPSY_LLM_BASE_URL", "AUTOPSY_LLM_MODEL")


def build_cases(
    reconstructor: ForensicReconstructor,
) -> list[Case]:
    views = []
    for case_id, note, scenario in CASES:
        with telemetry.start_case(case_id, scenario=note, world="observed"):
            result = scenario()
            report = reconstructor.reconstruct(
                case_id, result.chain, result.registry, updates=result.updates
            )
            telemetry.verdict(case_id, report.verdict, result.chain[-1].hash).finish()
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
    parser.add_argument(
        "--attest",
        type=Path,
        default=None,
        metavar="DIR",
        help="export HMAC-signed, self-contained verdict files here",
    )
    parser.add_argument(
        "--record",
        type=Path,
        default=None,
        metavar="FILE",
        help="record the reconstruction as an asciinema v2 cast",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        default=None,
        metavar="FILE",
        help="verify an attestation file standalone and exit 0 only if it holds",
    )
    args = parser.parse_args(argv)
    telemetry.init_from_env()

    if args.verify is not None:
        result = verify_file(args.verify, os.environ.get(DEFAULT_KEY_ENV, FALLBACK_KEY))
        mark = "\u2713" if result.valid else "\u2717"
        print(f"{mark} {args.verify}: {result.reason}")
        return 0 if result.valid else 1

    if args.live:
        live_session(input, sys.stdout, animate=not args.fast)
        return 0

    if args.poison is not None:
        try:
            choice = parse_poison(args.poison)
        except ValueError as error:
            parser.error(str(error))
        with telemetry.start_case(
            "LIVE", scenario=f"you poisoned {choice.field}", world="observed"
        ):
            result = run_live(choice)
            engine = CounterfactualEngine(
                agent_factory=agent_factory, clock_factory=clock_factory
            )
            reconstructor = ForensicReconstructor(counterfactual=engine)
            report = reconstructor.reconstruct("LIVE", result.chain, result.registry)
            telemetry.verdict("LIVE", report.verdict, result.chain[-1].hash).finish()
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
            extractor = telemetry.instrument_llm_client(
                extractor_from_env(
                    base_url=os.environ["AUTOPSY_LLM_BASE_URL"],
                    model=os.environ["AUTOPSY_LLM_MODEL"],
                    api_key=os.environ.get("AUTOPSY_LLM_API_KEY", ""),
                )
            )
        engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
        reconstructor = ForensicReconstructor(extractor=extractor, counterfactual=engine)
        views = build_cases(reconstructor)

    stream = sys.stdout
    recording = None
    if args.record is not None:
        recording = RecordingStream(sys.stdout)
        stream = recording

    if args.plain:
        for view in views:
            print(render_markdown(view.report))
    else:
        color = not args.no_color and (
            recording is not None or color_supported(sys.stdout)
        )
        Cinema(stream, color=color, animate=not args.fast).play(views)

    if recording is not None:
        recording.save(args.record)
        print(f"Recording saved to {args.record}")

    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        for view in views:
            path = args.out / f"{view.case_id.lower()}.md"
            path.write_text(render_markdown(view.report), encoding="utf-8")
        print(f"Markdown reports written to {args.out}")

    if args.html is not None:
        write_html(views, args.html)

    if args.attest is not None:
        key = os.environ.get(DEFAULT_KEY_ENV, FALLBACK_KEY)
        for view in views:
            name = f"{view.case_id.lower()}.attestation.json"
            export_attestation(view.report, view.chain, key, args.attest / name)
        print(f"Signed attestations written to {args.attest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
