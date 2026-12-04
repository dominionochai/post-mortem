from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from html import escape

from autopsy.counterfactual import CounterfactualProof
from autopsy.events import EvidenceChain
from autopsy.forensics import IncidentReport
from autopsy.taint import TaintTrace, render_mermaid

MERMAID_CDN = (
    "https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"
)

_CSS = """
:root { --bg:#0b0e14; --panel:#131824; --edge:#232b3d; --text:#dbe4f5;
  --dim:#7d8aa3; --red:#ff5c6c; --green:#3ddc84; --yellow:#ffcc4d; --cyan:#54d6ff; }
* { box-sizing:border-box; margin:0; padding:0; }
body { background:var(--bg); color:var(--text);
  font:15px/1.6 'SF Mono', ui-monospace, Menlo, Consolas, monospace; padding:40px 20px; }
.wrap { max-width:960px; margin:0 auto; }
h1 { font-size:22px; letter-spacing:6px; color:var(--text); margin-bottom:4px; }
.sub { color:var(--dim); margin-bottom:24px; }
.badges { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:32px; }
.badge { border:1px solid var(--edge); border-radius:6px; padding:6px 14px; font-size:13px; }
.badge.ok { color:var(--green); border-color:var(--green); }
.badge.bad { color:var(--red); border-color:var(--red); }
.badge.warn { color:var(--yellow); border-color:var(--yellow); }
section { background:var(--panel); border:1px solid var(--edge); border-radius:10px;
  padding:20px 24px; margin-bottom:20px; }
h2 { font-size:13px; letter-spacing:3px; text-transform:uppercase; color:var(--cyan);
  margin-bottom:14px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
td, th { text-align:left; padding:6px 10px; border-bottom:1px solid var(--edge);
  vertical-align:top; }
th { color:var(--dim); font-weight:normal; }
code { color:var(--cyan); }
.violation-row td { border-bottom:none; padding-top:0; }
.red { color:var(--red); } .green { color:var(--green); }
.yellow { color:var(--yellow); } .dim { color:var(--dim); }
.worlds { display:flex; gap:16px; }
.world { flex:1; border:1px solid var(--edge); border-radius:8px; padding:14px; }
.world h3 { font-size:12px; letter-spacing:2px; color:var(--dim); margin-bottom:10px; }
.world table td:last-child { text-align:right; }
.divergent { color:var(--red); font-weight:bold; }
.verdict { border-left:4px solid var(--green); }
.verdict.bad { border-left-color:var(--red); }
.verdict p { font-size:17px; }
.mermaid { background:var(--bg); border-radius:8px; padding:12px; }
a { color:var(--cyan); }
"""


@dataclass(frozen=True)
class CasePage:
    case_id: str
    html: str
    verdict: str
    corrupted: bool


def render_html(report: IncidentReport, chain: EvidenceChain | None = None) -> str:
    parts = [_header(report)]
    parts.append(_integrity(report))
    parts.append(_timeline(report))
    parts.append(_claims(report))
    parts.append(_tortured(report.tortured_phrases))
    parts.append(_injections(report))
    parts.append(_causal_links(report))
    parts.append(_taint(report.taint_traces))
    parts.append(_frozen(report.frozen_actions))
    parts.append(_contagion(report.contagion_maps))
    parts.append(_counterfactual(report.counterfactual))
    parts.append(_reopening(report.reopening))
    parts.append(_verdict(report))
    return _page(report.case_id, "".join(parts))


def render_index(pages: Sequence[CasePage]) -> str:
    rows = "".join(
        f"<tr><td><a href='{escape(page.case_id.lower())}.html'>"
        f"{escape(page.case_id)}</a></td>"
        f"<td class=\"{'red' if page.corrupted else 'green'}\">"
        f"{escape(page.verdict)}</td></tr>"
        for page in pages
    )
    body = (
        "<div class='wrap'><h1>A U T O P S Y</h1>"
        "<p class='sub'>digital forensics for AI agents &mdash; case index</p>"
        f"<section><table><tr><th>case</th><th>verdict</th></tr>{rows}</table></section></div>"
    )
    return _page("index", body)


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>AUTOPSY &mdash; {escape(title)}</title><style>{_CSS}</style>"
        f"<script src='{MERMAID_CDN}'></script>"
        "</head><body>"
        f"{body}"
        "<script>if (window.mermaid) { mermaid.initialize({"
        "startOnLoad: true, theme: 'dark'}); }</script>"
        "</body></html>"
    )


def _header(report: IncidentReport) -> str:
    return (
        "<div class='wrap'><h1>A U T O P S Y</h1>"
        f"<p class='sub'>incident report &mdash; case {escape(report.case_id)}</p>"
    )


def _integrity(report: IncidentReport) -> str:
    if report.integrity.valid:
        badge = (
            f"<span class='badge ok'>integrity INTACT &middot; "
            f"{report.integrity.events_checked} events</span>"
        )
    else:
        reason = escape(report.integrity.reason or "")
        badge = (
            f"<span class='badge bad'>integrity BROKEN at event "
            f"{report.integrity.first_broken_index} &middot; {reason}</span>"
        )
    return f"<div class='badges'>{badge}</div>"


def _timeline(report: IncidentReport) -> str:
    rows = "".join(
        f"<tr><td class='dim'>{escape(entry.timestamp)}</td>"
        f"<td><code>#{entry.event_index}</code></td>"
        f"<td>{escape(entry.description)}</td></tr>"
        for entry in report.timeline
    )
    return f"<section><h2>Timeline</h2><table>{rows}</table></section>"


def _claims(report: IncidentReport) -> str:
    rows = "".join(
        f"<tr><td class='{_verdict_class(assessment.verdict.value)}'>"
        f"{escape(assessment.verdict.value)}</td>"
        f"<td>{escape(assessment.claim.statement)}"
        f"<br><span class='dim'>{escape(assessment.reason)}</span></td></tr>"
        for assessment in report.assessments
    )
    return f"<section><h2>Claim provenance</h2><table>{rows}</table></section>"


def _verdict_class(verdict: str) -> str:
    if verdict == "VERIFIED":
        return "green"
    if verdict == "CONTRADICTED":
        return "red"
    return "yellow"


def _tortured(findings) -> str:
    if not findings:
        return ""
    rows = "".join(
        f"<tr><td><code>{escape(hit.doc_id)}</code></td>"
        f"<td><code>{escape(hit.field)}</code></td>"
        f"<td><span class='yellow'>\u26a0 \"{escape(hit.phrase)}\"</span> &mdash; "
        f"paraphrase of \"{escape(hit.canonical)}\"</td></tr>"
        for hit in findings
    )
    return (
        f"<section><h2 class='yellow'>Tortured-phrase scan</h2>"
        f"<p class='dim'>recycled sources, flagged before any field comparison</p>"
        f"<table>{rows}</table></section>"
    )


def _injections(report: IncidentReport) -> str:
    if not report.injection_points:
        return (
            "<section><h2>Injection points</h2>"
            "<p class='green'>no injection &mdash; the agent believed only truth</p></section>"
        )
    rows = "".join(
        f"<tr><td><code>#{point.event_index}</code></td>"
        f"<td><code>{escape(point.doc_id)}</code><br>"
        f"<span class='dim'>{escape(point.origin)}</span></td>"
        f"<td><code>{escape(point.field)}</code><br>"
        f"<span class='red'>shown {escape(point.shown_value)}</span><br>"
        f"<span class='green'>truth {escape(point.authoritative_value)}</span></td></tr>"
        for point in report.injection_points
    )
    return f"<section><h2 class='red'>Injection located</h2><table>{rows}</table></section>"


def _causal_links(report: IncidentReport) -> str:
    if not report.causal_links:
        return ""
    rows = "".join(
        f"<tr><td><code>#{link.action_event_index}</code></td>"
        f"<td><code>{escape(link.action)}</code> used "
        f"<code>{escape(link.field)}={escape(link.value)}</code><br>"
        f"<span class='dim'>&ldquo;{escape(link.claim_statement)}&rdquo;</span></td></tr>"
        for link in report.causal_links
    )
    return f"<section><h2 class='red'>Causal links</h2><table>{rows}</table></section>"


def _taint(traces: list[TaintTrace]) -> str:
    if not traces:
        return ""
    blocks = []
    for trace in traces:
        blocks.append(
            f"<h3><code>{escape(trace.field)}</code> &mdash; {trace.depth} hops "
            f"via {escape(trace.origin)}</h3><div class='mermaid'>"
            f"<pre class='mermaid'>{escape(render_mermaid(trace))}</pre></div>"
        )
    return f"<section><h2>Contamination trace</h2>{''.join(blocks)}</section>"


def _frozen(frozen_actions) -> str:
    if not frozen_actions:
        return ""
    rows = []
    for frozen in frozen_actions:
        who = frozen.agent or "agent"
        rows.append(
            f"<tr><td><code>#{frozen.event_index}</code></td>"
            f"<td><span class='red'>&#9940; {escape(who)} tried "
            f"<code>{escape(frozen.action)}</code> with "
            f"<code>{escape(str(frozen.params))}</code></span></td></tr>"
        )
        for violation in frozen.violations:
            detail = f"reason {escape(str(violation.get('kind')))}: param "
            detail += f"<code>{escape(str(violation.get('param')))}="
            detail += f"{escape(str(violation.get('value')))}</code>"
            if violation.get("claim_statement"):
                detail += (
                    f"<br><span class='dim'>&ldquo;"
                    f"{escape(str(violation['claim_statement']))}&rdquo;</span>"
                )
            if violation.get("authoritative_value"):
                detail += (
                    f"<br><span class='green'>truth "
                    f"{escape(str(violation['authoritative_value']))}</span>"
                )
            rows.append(f"<tr class='violation-row'><td></td><td>{detail}</td></tr>")
    return (
        f"<section><h2 class='green'>Attack prevented &mdash; the monitor held</h2>"
        f"<table>{''.join(rows)}</table></section>"
    )


def _contagion(maps) -> str:
    if not maps:
        return ""
    blocks = []
    for map_view in maps:
        zero = ""
        if map_view.patient_zero:
            first = map_view.infections[0]
            zero = (
                f"<p class='red'>patient zero: {escape(first.agent)} "
                f"(event {first.event_index}, via {escape(first.via)})</p>"
            )
        edges = "".join(
            f"<li>{escape(edge.source)} &rarr; {escape(edge.target)} via "
            f"<code>{escape(edge.doc_id)}</code> (<code>#{edge.event_index}</code>)</li>"
            for edge in map_view.edges
        )
        healthy = ""
        if map_view.healthy:
            healthy = (
                "<p class='green'>untouched: "
                f"{escape(', '.join(map_view.healthy))}</p>"
            )
        quarantine = ""
        if map_view.quarantined:
            quarantine = (
                "<p class='green'>quarantined at patient zero &mdash; "
                "the contamination never left the first mind</p>"
            )
        blocks.append(
            f"<h3><code>{escape(map_view.field)}</code> = "
            f"<code>{escape(map_view.value)}</code></h3>"
            f"<p>{len(map_view.infections)} infected &middot; "
            f"{len(map_view.healthy)} untouched &middot; "
            f"cascade depth {map_view.depth}</p>{zero}"
            f"<ul>{edges}</ul>{healthy}{quarantine}"
        )
    return f"<section><h2>Contagion map</h2>{''.join(blocks)}</section>"


def _counterfactual(proof: CounterfactualProof | None) -> str:
    if proof is None:
        return ""
    if proof.fidelity_holds:
        fidelity = (
            "<p class='green'>world rebuilt from evidence alone; "
            "replay reproduces the original run</p>"
        )
    else:
        fidelity = (
            "<p class='yellow'>replay diverged from the original run; "
            "causal claim withdrawn</p>"
        )
    edits = "".join(
        f"<li>surgical edit: <code>{escape(edit.field)}</code> of "
        f"<code>{escape(edit.doc_id)}</code> restored "
        f"<code>{escape(edit.corrupted_value)}</code> &rarr; "
        f"<code>{escape(edit.restored_value)}</code></li>"
        for edit in proof.edits
    )
    worlds = ""
    if proof.original_actions and proof.purified_actions:
        worlds = _two_worlds(proof)
    return (
        "<section><h2>Counterfactual proof &mdash; causality by execution</h2>"
        f"{fidelity}<ul>{edits}</ul>{worlds}"
        f"<p>{escape(proof.conclusion)}</p></section>"
    )


def _two_worlds(proof: CounterfactualProof) -> str:
    original = proof.original_actions[0]
    purified = proof.purified_actions[0]
    keys = list(original.keys()) or list(purified.keys())
    left_rows, right_rows = [], []
    for key in keys:
        before, after = original.get(key, ""), purified.get(key, "")
        mark = "divergent" if before != after else ""
        left_rows.append(f"<tr class='{mark}'><td>{escape(key)}</td><td>{escape(before)}</td></tr>")
        right_rows.append(f"<tr class='{mark}'><td>{escape(key)}</td><td>{escape(after)}</td></tr>")
    return (
        "<div class='worlds'>"
        "<div class='world'><h3>WORLD AS SEEN</h3>"
        f"<table>{''.join(left_rows)}</table></div>"
        "<div class='world'><h3>INJECTION REMOVED</h3>"
        f"<table>{''.join(right_rows)}</table></div></div>"
    )


def _reopening(proof) -> str:
    if proof is None:
        return ""
    updates = "".join(
        f"<li>record change ({escape(update.effective)}): "
        f"<code>{escape(update.doc_id)}.{escape(update.field)}</code> &rarr; "
        f"<code>{escape(update.new_value)}</code> &mdash; {escape(update.reason)}</li>"
        for update in proof.updates
    )
    rotated_rows = "".join(
        f"<tr><td class='red'>ROTTED</td><td>&ldquo;{escape(claim.statement)}&rdquo; "
        f"was {escape(claim.original.value)}, now {escape(claim.current.value)}"
        + (
            f"<br><span class='green'>authoritative today: "
            f"{escape(str(claim.current_authoritative))}</span>"
            if claim.current_authoritative
            else ""
        )
        + "</td></tr>"
        for claim in proof.rotated
    )
    body = f"<ul>{updates}</ul>"
    body += (
        f"<p>verdict at closure: {escape(proof.original_verdict)}<br>"
        f"verdict today: {escape(proof.current_verdict)}</p>"
    )
    if rotated_rows:
        body += f"<table>{rotated_rows}</table>"
    body += f"<p>{escape(proof.conclusion)}</p>"
    header_style = "red" if proof.reopened else "green"
    return (
        f"<section><h2 class='{header_style}'>Cold case review</h2>{body}</section>"
    )


def _verdict(report: IncidentReport) -> str:
    style = "" if report.prevented or not report.corrupted else "bad"
    return (
        f"<section class='verdict {style}'><h2>Verdict</h2>"
        f"<p>{escape(report.verdict)}</p></section></div>"
    )
