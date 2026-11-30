from __future__ import annotations

import argparse
import sys
from pathlib import Path

from autopsy.forensics import ForensicReconstructor
from autopsy.report import render_markdown
from autopsy.scenarios import clean_scenario, poisoned_scenario


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="autopsy",
        description="Digital forensics for AI agents: run the demo incident scenarios.",
    )
    parser.add_argument("--out", type=Path, default=None, help="write markdown reports here")
    args = parser.parse_args(argv)

    reconstructor = ForensicReconstructor()
    results = [
        ("CLEAN-001", clean_scenario(), "clean run: invoice matches the vendor master"),
        ("CASE-2043", poisoned_scenario(), "poisoned run: invoice arrives with a swapped account"),
    ]

    reports = []
    for case_id, result, note in results:
        report = reconstructor.reconstruct(case_id, result.chain, result.registry)
        print(f"\n{'=' * 72}\n{case_id} — {note}\n{'=' * 72}")
        rendered = render_markdown(report)
        print(rendered)
        reports.append((case_id, rendered))

    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        for case_id, rendered in reports:
            (args.out / f"{case_id.lower()}.md").write_text(rendered, encoding="utf-8")
        print(f"Reports written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
