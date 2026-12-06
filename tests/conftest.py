from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from netcompliance.engine import RuleResult, evaluate_rule
from netcompliance.model import Device, build_device
from netcompliance.rules import Rule, load_rules

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def cfg(text: str) -> str:
    return textwrap.dedent(text).strip("\n") + "\n"


def device(text: str, source: str = "test.cfg") -> Device:
    return build_device(cfg(text), source=source)


@pytest.fixture(scope="session")
def baseline() -> list[Rule]:
    return load_rules()


@pytest.fixture(scope="session")
def rule_by_id(baseline: list[Rule]):
    index = {r.id: r for r in baseline}
    return index.__getitem__


@pytest.fixture
def run_rule(rule_by_id):
    def _run(rule_id: str, text: str) -> RuleResult:
        return evaluate_rule(rule_by_id(rule_id), device(text))

    return _run
