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

    if report.tortured_phrases:
        lines.append("## Tortured-phrase scan")
        lines.append("")
        for hit in report.tortured_phrases:
            lines.append(
                f"- `⚠ {hit.doc_id}` field `{hit.field}`: \"{hit.phrase}\" "
                f"— paraphrase of \"{hit.canonical}\". Recycled source; treat as untrusted."
            )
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

    if report.frozen_actions:
        lines.extend(_render_frozen(report.frozen_actions))

    if report.contagion_maps:
        lines.extend(_render_contagion(report.contagion_maps))

    if report.counterfactual is not None:
        lines.extend(_render_counterfactual(report.counterfactual))

    if report.reopening is not None:
        lines.extend(_render_reopening(report.reopening))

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


def _render_frozen(frozen_actions) -> list[str]:
    lines = ["## Frozen actions", ""]
    for frozen in frozen_actions:
        lines.append(
            f"- Event {frozen.event_index} ({frozen.timestamp}): monitor froze "
            f"`{frozen.action}` requested by `{frozen.agent or 'agent'}` with "
            f"params {frozen.params}."
        )
        for violation in frozen.violations:
            lines.append(
                f"  - {violation.get('kind')}: param `{violation.get('param')}` = "
                f"`{violation.get('value')}`"
            )
            if violation.get("claim_statement"):
                lines.append(
                    f"    traces to contradicted belief: \"{violation['claim_statement']}\""
                )
            if violation.get("authoritative_value"):
                lines.append(f"    authoritative value: `{violation['authoritative_value']}`")
    lines.append("")
    return lines


def _render_contagion(maps) -> list[str]:
    lines = ["## Contagion map", ""]
    for map_view in maps:
        lines.append(
            f"### `{map_view.field}` = `{map_view.value}` — "
            f"{len(map_view.infections)} agents infected, "
            f"{len(map_view.healthy)} untouched, cascade depth {map_view.depth}"
        )
        if map_view.patient_zero:
            zero = map_view.infections[0]
            lines.append(
                f"- Patient zero: `{zero.agent}` (event {zero.event_index}, "
                f"via {zero.via})"
            )
        for edge in map_view.edges:
            lines.append(
                f"- Spread: `{edge.source}` → `{edge.target}` via document "
                f"`{edge.doc_id}` (event {edge.event_index})"
            )
        if map_view.healthy:
            lines.append(f"- Untouched: {', '.join(f'`{agent}`' for agent in map_view.healthy)}")
        if map_view.quarantined:
            lines.append(
                "- **Quarantined at patient zero — the contamination never "
                "left the first mind.**"
            )
        lines.append("")
    return lines


def _render_reopening(proof) -> list[str]:
    lines = ["## Cold case review", ""]
    for update in proof.updates:
        lines.append(
            f"- Record change ({update.effective}): `{update.doc_id}.{update.field}` "
            f"→ `{update.new_value}` — {update.reason}"
        )
    lines.append(f"- Verdict at closure: {proof.original_verdict}")
    lines.append(f"- Verdict today: {proof.current_verdict}")
    for claim in proof.rotated:
        lines.append(
            f"- ROTTED: \"{claim.statement}\" was {claim.original.value}, "
            f"now {claim.current.value}"
        )
        if claim.current_authoritative is not None:
            lines.append(f"  - authoritative value today: `{claim.current_authoritative}`")
    lines.append("")
    lines.append(f"**{proof.conclusion}**")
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
