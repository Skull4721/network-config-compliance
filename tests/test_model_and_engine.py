from __future__ import annotations

from pathlib import Path

import pytest

from netcompliance.engine import (
    FAIL,
    NOT_APPLICABLE,
    PASS,
    WAIVED,
    DeviceResult,
    RuleResult,
    audit_device,
    audit_fleet,
    evaluate_rule,
    score_results,
)
from netcompliance.model import description_tags, discover_configs, load_device
from netcompliance.rules import rule_from_dict

from .conftest import device


def make_rule(**overrides):
    data = {
        "id": "T-001",
        "title": "test rule",
        "severity": "high",
        "description": "d",
        "remediation": ["fix it"],
        "check": {"type": "global_present", "pattern": "^ip ssh version 2$"},
    }
    data.update(overrides)
    return rule_from_dict(data)


# ------------------------------------------------------------------ model


@pytest.mark.parametrize(
    ("desc", "tags"),
    [
        ("[user] Floor 2", {"user"}),
        ("[edge, isp] Uplink", {"edge", "isp"}),
        ("[role:uplink] to core", {"uplink"}),
        ("no tags here", set()),
        ("[USER][Voice]", {"user", "voice"}),
    ],
)
def test_description_tags(desc: str, tags: set[str]) -> None:
    assert description_tags(desc) == tags


def test_interface_modes_roles_and_device_type() -> None:
    dev = device(
        """
        hostname sw1
        interface GigabitEthernet1/0/1
         description [user] desk
         switchport mode access
        interface GigabitEthernet1/0/2
         description spare
         switchport mode access
         shutdown
        interface TenGigabitEthernet1/1/1
         switchport mode trunk
        interface Vlan10
         ip address 10.0.0.1 255.255.255.0
        interface GigabitEthernet0/0
         no ip address
        """
    )
    assert dev.device_type == "switch"
    by_name = {i.name: i for i in dev.interfaces}
    assert by_name["GigabitEthernet1/0/1"].roles == {"user", "access"}
    assert by_name["GigabitEthernet1/0/2"].shutdown and "unused" in by_name["GigabitEthernet1/0/2"].roles
    assert by_name["TenGigabitEthernet1/1/1"].mode == "trunk"
    assert by_name["Vlan10"].mode == "routed" and not by_name["Vlan10"].physical
    assert by_name["GigabitEthernet0/0"].mode == "none"


def test_device_type_inference() -> None:
    assert device("hostname r1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n").device_type == "router"
    assert device("hostname s1\nspanning-tree mode rapid-pvst\n").device_type == "switch"
    assert device("! ncc-device-type: Firewall\nspanning-tree mode pvst\n").device_type == "firewall"


def test_hostname_falls_back_to_file_name() -> None:
    assert device("interface Gi0/0\n", source="lab-rtr-9.cfg").name == "lab-rtr-9"


def test_waivers_parsed() -> None:
    dev = device("! ncc-waive: ncc-snmp-003 legacy NMS until Q1\n! ncc-waive: NCC-LOG-002\nhostname r\n")
    assert dev.waivers == {"NCC-SNMP-003": "legacy NMS until Q1", "NCC-LOG-002": "no reason given"}


def test_discover_and_load(tmp_path: Path) -> None:
    (tmp_path / "b.cfg").write_text("hostname b\n")
    (tmp_path / "a.txt").write_text("hostname a\n")
    (tmp_path / "notes.md").write_text("# not a config\n")
    (tmp_path / "sub").mkdir()
    found = discover_configs(tmp_path)
    assert [p.name for p in found] == ["a.txt", "b.cfg"]
    assert discover_configs(found[0]) == [found[0]]
    assert load_device(found[1]).name == "b"
    with pytest.raises(FileNotFoundError):
        discover_configs(tmp_path / "missing")


# ----------------------------------------------------------------- engine


def test_device_type_filter_marks_not_applicable() -> None:
    rule = make_rule(applies_to={"device_types": ["switch"]})
    assert evaluate_rule(rule, device("hostname r1\n")).status == NOT_APPLICABLE


def test_when_present_precondition() -> None:
    rule = make_rule(applies_to={"when_present": "^snmp-server "})
    assert evaluate_rule(rule, device("hostname r\n")).status == NOT_APPLICABLE
    assert evaluate_rule(rule, device("snmp-server location x\n")).status == FAIL


def test_waived_rule_keeps_findings_but_is_not_scored() -> None:
    dev = device("! ncc-waive: T-001 lab device\nhostname r\n")
    result = evaluate_rule(make_rule(), dev)
    assert result.status == WAIVED
    assert result.waiver_reason == "lab device"
    assert result.findings
    assert score_results([result]) == 100.0


def test_min_count() -> None:
    rule = make_rule(check={"type": "global_present", "pattern": "^ntp server ", "min_count": 2})
    assert evaluate_rule(rule, device("ntp server 1.1.1.1\n")).status == FAIL
    assert evaluate_rule(rule, device("ntp server 1.1.1.1\nntp server 2.2.2.2\n")).status == PASS


def test_section_if_missing_pass() -> None:
    rule = make_rule(check={"type": "section", "parent": "^line aux ", "require": ["^no exec$"], "if_missing": "pass"})
    assert evaluate_rule(rule, device("hostname r\n")).status == PASS
    assert evaluate_rule(rule, device("line aux 0\n exec-timeout 1\n")).status == FAIL


def test_exec_timeout_if_missing_fail() -> None:
    rule = make_rule(check={"type": "exec_timeout", "parent": "^line aux ", "if_missing": "fail"})
    assert evaluate_rule(rule, device("hostname r\n")).status == FAIL


def test_exclude_roles_and_include_shutdown() -> None:
    rule = make_rule(
        applies_to={"exclude_roles": ["trunk"]},
        check={"type": "interface", "require": ["^description "], "include_shutdown": True},
    )
    dev = device("interface Gi0/1\n shutdown\ninterface Gi0/2\n switchport mode trunk\n")
    result = evaluate_rule(rule, dev)
    assert result.status == FAIL
    assert [f.section for f in result.findings] == ["interface Gi0/1"]


def test_forbid_message_redacts_secrets() -> None:
    rule = make_rule(check={"type": "section", "parent": "^line vty", "forbid": ["^password "]})
    result = evaluate_rule(rule, device("line vty 0 4\n password 7 0822455D0A16\n"))
    assert "0822455D0A16" not in result.findings[0].message
    assert "<redacted>" in result.findings[0].message


def test_global_absent_message_redacts_but_keeps_default_community() -> None:
    rule = make_rule(check={"type": "global_absent", "pattern": "^snmp-server community "})
    result = evaluate_rule(rule, device("snmp-server community s3cr3t RO\nsnmp-server community public RO\n"))
    messages = [f.message for f in result.findings]
    assert "s3cr3t" not in " ".join(messages)
    assert any("public" in m for m in messages)


def test_scoring_is_severity_weighted() -> None:
    crit, low = make_rule(severity="critical"), make_rule(id="T-002", severity="low")
    results = [RuleResult(crit, PASS), RuleResult(low, FAIL)]
    assert score_results(results) == round(100 * 10 / 11, 1)
    assert score_results([RuleResult(crit, NOT_APPLICABLE)]) == 100.0


def test_device_result_helpers_and_fix_script(baseline) -> None:
    dev = device(
        """
        hostname sw
        interface Gi1/0/1
         switchport mode access
        interface Gi1/0/2
         switchport mode access
        line vty 0 4
         transport input telnet
        """
    )
    dr = audit_device(dev, baseline)
    assert isinstance(dr, DeviceResult)
    assert dr.score < 50
    assert sum(dr.status_counts().values()) == len(baseline)
    assert dr.counts()["high"] >= 3
    script = dr.fix_script()
    # Each interface gets its own block, global commands appear once.
    assert script.count("interface Gi1/0/1") == script.count("interface Gi1/0/2") >= 1
    assert script.count("ip ssh version 2") == 1
    vty = next(r for r in dr.results if r.rule.id == "NCC-MGMT-001")
    assert len(vty.findings) == 2  # missing ssh-only + forbidden telnet
    assert vty.remediation_blocks() == [["line vty 0 4", " transport input ssh", " exit"]]


def test_fleet_aggregation(baseline) -> None:
    good = device("hostname a\nip ssh version 2\n")
    bad = device("hostname b\nsnmp-server community public RO\n")
    fleet = audit_fleet([good, bad], baseline)
    assert fleet.counts()["critical"] >= 2
    assert fleet.worst_severity() == "critical"
    top_rule, n = fleet.rule_failure_counts()[0]
    assert n == 2 and top_rule.severity == "critical"
    assert 0 < fleet.score < 100


def test_empty_fleet() -> None:
    fleet = audit_fleet([], [])
    assert fleet.score == 100.0
    assert fleet.worst_severity() is None
