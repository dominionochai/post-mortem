from __future__ import annotations

from autopsy.counterfactual import CounterfactualProof
from autopsy.forensics import IncidentReport
from autopsy.taint import TaintTrace, render_mermaid


def render_markdown(report: IncidentReport) -> str:
    lines: list[str] = []
    lines.append(f"# AUTOPSY INCIDENT REPORT — case {report.case_id}")
    lines.append("")
    lines.append(f"- Events in evidence chain: {report.events}")
    integrity = "INTACT" if report.integrity.valid else f"BROKEN ({report.integrity.reason})"
    lines.append(f"- Evidence integrity: {integrity}")
    lines.append("")

    lines.append("## Timeline")
    lines.append("")
    for entry in report.timeline:
        lines.append(f"- `{entry.timestamp}` (event {entry.event_index}) {entry.description}")
    lines.append("")

    lines.append("## Claim provenance")
    lines.append("")
    for assessment in report.assessments:
        lines.append(f"### [{assessment.verdict.value}] {assessment.claim.statement}")
        lines.append(f"- {assessment.reason}")
        if assessment.cited_value is not None:
            lines.append(f"- Value the agent was shown: `{assessment.cited_value}`")
        if assessment.authoritative_value is not None:
            lines.append(f"- Authoritative value: `{assessment.authoritative_value}`")
        lines.append("")

    if report.injection_points:
        lines.append("## Injection points")
        lines.append("")
        for point in report.injection_points:
            lines.append(
                f"- Event {point.event_index} ({point.timestamp}): document `{point.doc_id}` "
                f"from `{point.origin}` showed `{point.field}={point.shown_value}` while the "
                f"authoritative record says `{point.authoritative_value}`."
            )
        lines.append("")

    if report.causal_links:
        lines.append("## Causal links")
        lines.append("")
        for link in report.causal_links:
            lines.append(
                f"- Event {link.action_event_index}: action `{link.action}` used "
                f"`{link.field}={link.value}` — the exact value from the contradicted belief: "
                f"\"{link.claim_statement}\"."
            )
        lines.append("")

    if report.taint_traces:
        lines.extend(_render_taint(report.taint_traces))

    if report.counterfactual is not None:
        lines.extend(_render_counterfactual(report.counterfactual))

    lines.append("## Verdict")
    lines.append("")
    lines.append(f"**{report.verdict}**")
    lines.append("")
    return "\n".join(lines)


def _render_taint(traces: list[TaintTrace]) -> list[str]:
    lines = ["## Contamination trace", ""]
    for trace in traces:
        lines.append(
            f"### `{trace.field}` entered via {trace.origin} — {trace.depth} hops "
            f"from source to damage"
        )
        lines.append("")
        lines.append("```mermaid")
        lines.append(render_mermaid(trace))
        lines.append("```")
        lines.append("")
    return lines


def _render_counterfactual(proof: CounterfactualProof) -> list[str]:
    lines = ["## Counterfactual proof", ""]
    if proof.fidelity_holds:
        lines.append(
            "- World reconstruction fidelity: **HELD** — replay reproduced the original run"
        )
    else:
        lines.append(
            "- World reconstruction fidelity: **FAILED** — replay diverged from the original run"
        )
    for edit in proof.edits:
        lines.append(
            f"- Surgical edit: `{edit.field}` of `{edit.doc_id}` (from {edit.origin}) "
            f"restored `'{edit.corrupted_value}'` → `'{edit.restored_value}'`"
        )
    for name, (before, after) in proof.divergent_params.items():
        lines.append(f"- Outcome flip: `{name}` `'{before}'` → `'{after}'`")
    lines.append("")
    lines.append(f"**{proof.conclusion}**")
    lines.append("")
    return lines
