from __future__ import annotations

import io

from autopsy.cinema import Case, Cinema, Palette, color_supported
from autopsy.counterfactual import CounterfactualEngine
from autopsy.forensics import ForensicReconstructor
from autopsy.scenarios import (
    agent_factory,
    clean_scenario,
    clock_factory,
    poisoned_scenario,
)


def build_cases():
    engine = CounterfactualEngine(agent_factory=agent_factory, clock_factory=clock_factory)
    reconstructor = ForensicReconstructor(counterfactual=engine)
    views = []
    for case_id, note, scenario in [
        ("CLEAN-001", "control run", clean_scenario),
        ("CASE-2043", "swapped account", poisoned_scenario),
    ]:
        result = scenario()
        report = reconstructor.reconstruct(case_id, result.chain, result.registry)
        views.append(Case(case_id=case_id, note=note, chain=result.chain, report=report))
    return views


def render(color: bool = False) -> str:
    stream = io.StringIO()
    Cinema(stream, color=color, animate=False).play(build_cases())
    return stream.getvalue()


def test_plain_reconstruction_tells_the_story_without_ansi() -> None:
    text = render(color=False)

    assert "A U T O P S Y" in text
    assert "CASE-2043" in text
    assert "CHAIN INTACT" in text
    assert "INJECTION LOCATED" in text
    assert "7729-0031-8804" in text
    assert "5019-8842-3317" in text
    assert "WORLD AS SEEN" in text
    assert "INJECTION REMOVED" in text
    assert "Causality proven by execution" in text
    assert "made to" in text and "believe" in text
    assert "\x1b[" not in text


def test_color_mode_emits_ansi_codes() -> None:
    assert "\x1b[" in render(color=True)


def test_palette_disabled_produces_plain_text() -> None:
    assert Palette(False).red("x") == "x"
    assert Palette(True).red("x") == "\x1b[1;31mx\x1b[0m"


def test_color_support_detection_respects_no_color(monkeypatch) -> None:
    import io as io_module

    monkeypatch.delenv("NO_COLOR", raising=False)
    assert color_supported(io_module.StringIO()) is False

    class FakeTTY(io_module.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setenv("NO_COLOR", "1")
    assert color_supported(FakeTTY()) is False

    monkeypatch.delenv("NO_COLOR")
    assert color_supported(FakeTTY()) is True
