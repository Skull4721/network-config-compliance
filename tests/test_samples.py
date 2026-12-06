"""The shipped sample data must keep demonstrating what the README says it does."""

from __future__ import annotations

import yaml

from netcompliance.drift import compare_configs, compare_to_golden
from netcompliance.engine import FAIL, WAIVED, audit_fleet
from netcompliance.model import discover_configs, load_device
from netcompliance.parser import parse_config

from .conftest import SAMPLES


def fleet(baseline):
    return audit_fleet([load_device(p) for p in discover_configs(SAMPLES / "configs")], baseline)


def test_eight_sample_devices_with_mixed_types(baseline) -> None:
    result = fleet(baseline)
    assert len(result.devices) == 8
    types = {d.device.name: d.device.device_type for d in result.devices}
    assert types["core-rtr-01"] == "router" and types["access-sw-01"] == "switch"
    assert set(types.values()) == {"router", "switch"}


def test_every_sample_has_at_least_one_planted_problem(baseline) -> None:
    for d in fleet(baseline).devices:
        assert d.findings, f"{d.device.name} has no findings"


def test_fixed_config_passes_everything(baseline) -> None:
    dev = load_device(SAMPLES / "fixed" / "access-sw-01.cfg")
    result = audit_fleet([dev], baseline)
    assert result.score == 100.0
    assert not any(r.status == FAIL for r in result.devices[0].results)


def test_core_router_waiver_is_honoured(baseline) -> None:
    core = next(d for d in fleet(baseline).devices if d.device.name == "core-rtr-01")
    snmp = next(r for r in core.results if r.rule.id == "NCC-SNMP-003")
    assert snmp.status == WAIVED and "CHG-1042" in snmp.waiver_reason


def test_banner_contents_do_not_create_fake_interfaces() -> None:
    edge = load_device(SAMPLES / "configs" / "edge-rtr-01.cfg")
    assert "GigabitEthernet9/9/9" not in {i.name for i in edge.interfaces}


def test_fixed_matches_golden_and_original_does_not() -> None:
    template = (SAMPLES / "golden" / "access-switch.j2").read_text()
    variables = yaml.safe_load((SAMPLES / "golden" / "vars" / "access-sw-01.yaml").read_text())
    fixed = parse_config((SAMPLES / "fixed" / "access-sw-01.cfg").read_text())
    before = parse_config((SAMPLES / "configs" / "access-sw-01.cfg").read_text())
    assert not compare_to_golden(template, variables, fixed).has_drift
    assert compare_to_golden(template, variables, before).has_drift
    assert compare_configs(before, fixed).has_drift
