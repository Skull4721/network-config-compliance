"""One or more pass and fail fixtures for every rule in the built-in baseline."""

from __future__ import annotations

import pytest

from netcompliance.engine import FAIL, NOT_APPLICABLE, PASS

# A trunk port makes a config infer as a switch without adding access ports.
SWITCH = "interface TenGigabitEthernet1/1/1\n switchport trunk native vlan 999\n switchport mode trunk\n"

CASES: list[tuple[str, str, str, str]] = [
    # (rule id, expected status, case name, config)
    ("NCC-MGMT-001", PASS, "ssh only", "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input ssh\n"),
    ("NCC-MGMT-001", FAIL, "telnet and ssh", "line vty 0 4\n transport input telnet ssh\n"),
    ("NCC-MGMT-001", FAIL, "all", "line vty 0 4\n transport input all\n"),
    ("NCC-MGMT-001", FAIL, "no transport line (image default)", "line vty 0 4\n login local\n"),
    (
        "NCC-MGMT-001",
        FAIL,
        "one of two vty ranges bad",
        "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input telnet\n",
    ),
    ("NCC-MGMT-002", PASS, "v2", "ip ssh version 2\n"),
    ("NCC-MGMT-002", FAIL, "not pinned", "ip ssh time-out 60\n"),
    ("NCC-MGMT-003", PASS, "acl", "line vty 0 4\n access-class MGMT in\n"),
    ("NCC-MGMT-003", PASS, "acl vrf-also", "line vty 0 4\n access-class MGMT in vrf-also\n"),
    ("NCC-MGMT-003", FAIL, "outbound only", "line vty 0 4\n access-class MGMT out\n"),
    ("NCC-MGMT-003", FAIL, "no vty section", "hostname r1\n"),
    ("NCC-MGMT-004", PASS, "5 minutes", "line con 0\n exec-timeout 5 0\n"),
    ("NCC-MGMT-004", PASS, "exactly 10", "line con 0\n exec-timeout 10\n"),
    ("NCC-MGMT-004", FAIL, "disabled", "line con 0\n exec-timeout 0 0\n"),
    ("NCC-MGMT-004", FAIL, "30 minutes", "line con 0\n exec-timeout 30 0\n"),
    ("NCC-MGMT-004", FAIL, "10 min 30 s", "line con 0\n exec-timeout 10 30\n"),
    ("NCC-MGMT-004", FAIL, "missing", "line con 0\n stopbits 1\n"),
    ("NCC-MGMT-005", PASS, "vty 10", "line vty 0 4\n exec-timeout 10 0\nline vty 5 15\n exec-timeout 3 0\n"),
    ("NCC-MGMT-005", FAIL, "vty 5 15 missing", "line vty 0 4\n exec-timeout 10 0\nline vty 5 15\n login\n"),
    ("NCC-MGMT-006", PASS, "disabled", "no ip http server\nip http secure-server\n"),
    ("NCC-MGMT-006", FAIL, "enabled", "ip http server\n"),
    ("NCC-MGMT-007", PASS, "login banner", "banner login ^C\nAuthorized only\n^C\n"),
    ("NCC-MGMT-007", PASS, "motd banner", "banner motd #Authorized only#\n"),
    ("NCC-MGMT-007", FAIL, "exec banner only", "banner exec ^C\nhello\n^C\n"),
    ("NCC-AUTH-001", PASS, "type 9", "enable secret 9 $9$abc$def\n"),
    ("NCC-AUTH-001", FAIL, "password only", "enable password cisco\n"),
    ("NCC-AUTH-002", PASS, "secret only", "enable secret 9 $9$abc$def\n"),
    ("NCC-AUTH-002", FAIL, "legacy password", "enable secret 9 $9$abc\nenable password 7 0822455D0A16\n"),
    ("NCC-AUTH-003", PASS, "on", "service password-encryption\n"),
    ("NCC-AUTH-003", FAIL, "explicitly off", "no service password-encryption\n"),
    ("NCC-AUTH-004", PASS, "secret", "username admin privilege 15 secret 9 $9$x$y\n"),
    ("NCC-AUTH-004", PASS, "no local users", "hostname r1\n"),
    ("NCC-AUTH-004", FAIL, "type 7", "username admin privilege 15 password 7 13061E010803\n"),
    ("NCC-AUTH-004", FAIL, "clear text", "username helpdesk password 0 Summer2026\n"),
    ("NCC-AUTH-005", PASS, "on", "aaa new-model\n"),
    ("NCC-AUTH-005", FAIL, "off", "no aaa new-model\n"),
    ("NCC-SNMP-001", PASS, "custom community", "snmp-server community Xr7-ops RO 10\n"),
    ("NCC-SNMP-001", PASS, "community containing public", "snmp-server community publicity RO\n"),
    ("NCC-SNMP-001", FAIL, "public", "snmp-server community public RO\n"),
    ("NCC-SNMP-001", FAIL, "Private mixed case", "snmp-server community Private RW\n"),
    ("NCC-SNMP-002", PASS, "RO", "snmp-server community Xr7 RO\n"),
    ("NCC-SNMP-002", FAIL, "RW", "snmp-server community Xr7 RW\n"),
    ("NCC-SNMP-002", FAIL, "RW with view", "snmp-server community Xr7 view ALL RW 10\n"),
    ("NCC-SNMP-003", PASS, "v3 only", "snmp-server group NMS v3 priv\n"),
    ("NCC-SNMP-003", FAIL, "v2c community", "snmp-server community Xr7 RO\n"),
    ("NCC-SNMP-004", PASS, "priv", "snmp-server group NMS v3 priv read V\n"),
    ("NCC-SNMP-004", FAIL, "auth only", "snmp-server group NMS v3 auth read V\n"),
    ("NCC-SNMP-004", FAIL, "noauth", "snmp-server group NMS v3 noauth\n"),
    ("NCC-SNMP-004", NOT_APPLICABLE, "no v3 groups", "snmp-server location lab\n"),
    ("NCC-LOG-001", PASS, "logging host", "logging host 10.1.1.1\n"),
    ("NCC-LOG-001", PASS, "logging host vrf", "logging host 10.1.1.1 vrf Mgmt-intf\n"),
    ("NCC-LOG-001", PASS, "legacy form", "logging 10.1.1.1\n"),
    ("NCC-LOG-001", FAIL, "buffered only", "logging buffered 64000\nlogging trap informational\n"),
    ("NCC-LOG-002", PASS, "datetime", "service timestamps log datetime msec localtime\n"),
    ("NCC-LOG-002", FAIL, "uptime", "service timestamps log uptime\n"),
    ("NCC-TIME-001", PASS, "two servers", "ntp server 10.0.0.1\nntp server 10.0.0.2 prefer\n"),
    ("NCC-TIME-001", FAIL, "none", "clock timezone CST -6 0\n"),
    (
        "NCC-L2-001",
        PASS,
        "unused and shut",
        SWITCH + "interface Gi1/0/5\n description [unused]\n switchport mode access\n shutdown\n",
    ),
    (
        "NCC-L2-001",
        FAIL,
        "spare and up",
        SWITCH + "interface Gi1/0/5\n description spare port\n switchport mode access\n",
    ),
    (
        "NCC-L2-001",
        NOT_APPLICABLE,
        "no unused ports",
        SWITCH + "interface Gi1/0/1\n description [user] desk\n switchport mode access\n",
    ),
    (
        "NCC-L2-002",
        PASS,
        "vlan 20",
        SWITCH + "interface Gi1/0/1\n switchport access vlan 20\n switchport mode access\n",
    ),
    (
        "NCC-L2-002",
        PASS,
        "vlan 100 not vlan 1",
        SWITCH + "interface Gi1/0/1\n switchport access vlan 100\n switchport mode access\n",
    ),
    (
        "NCC-L2-002",
        FAIL,
        "explicit vlan 1",
        SWITCH + "interface Gi1/0/1\n switchport access vlan 1\n switchport mode access\n",
    ),
    ("NCC-L2-002", FAIL, "implicit vlan 1", SWITCH + "interface Gi1/0/1\n switchport mode access\n"),
    (
        "NCC-L2-002",
        PASS,
        "shut port ignored",
        SWITCH
        + "interface Gi1/0/9\n switchport mode access\n shutdown\n"
        + "interface Gi1/0/1\n switchport access vlan 9\n switchport mode access\n",
    ),
    (
        "NCC-L2-003",
        PASS,
        "per port",
        SWITCH + "interface Gi1/0/1\n switchport mode access\n spanning-tree bpduguard enable\n",
    ),
    (
        "NCC-L2-003",
        PASS,
        "global default",
        SWITCH + "spanning-tree portfast edge bpduguard default\ninterface Gi1/0/1\n switchport mode access\n",
    ),
    ("NCC-L2-003", FAIL, "missing", SWITCH + "interface Gi1/0/1\n switchport mode access\n spanning-tree portfast\n"),
    (
        "NCC-L2-003",
        NOT_APPLICABLE,
        "uplink excluded",
        SWITCH + "interface Gi1/0/24\n description [uplink] to router\n switchport mode access\n",
    ),
    (
        "NCC-L2-004",
        PASS,
        "port-security",
        SWITCH + "interface Gi1/0/1\n description [user] desk\n switchport mode access\n switchport port-security\n",
    ),
    (
        "NCC-L2-004",
        PASS,
        "802.1X",
        SWITCH
        + "interface Gi1/0/1\n description [user] desk\n switchport mode access\n authentication port-control auto\n",
    ),
    (
        "NCC-L2-004",
        FAIL,
        "only a maximum set",
        SWITCH
        + "interface Gi1/0/1\n description [user] desk\n switchport mode access\n switchport port-security maximum 2\n",
    ),
    (
        "NCC-L2-004",
        NOT_APPLICABLE,
        "printer port not tagged user",
        SWITCH + "interface Gi1/0/1\n description [printer]\n switchport mode access\n",
    ),
    ("NCC-L2-005", PASS, "native 999", SWITCH),
    ("NCC-L2-005", FAIL, "native default", "interface Te1/1/1\n switchport mode trunk\n"),
    ("NCC-L2-005", FAIL, "native 1", "interface Te1/1/1\n switchport trunk native vlan 1\n switchport mode trunk\n"),
    (
        "NCC-EDGE-001",
        PASS,
        "per interface",
        "interface Gi0/0/0\n description [edge] ISP\n ip address 192.0.2.2 255.255.255.252\n no cdp enable\n",
    ),
    (
        "NCC-EDGE-001",
        PASS,
        "global off",
        "no cdp run\ninterface Gi0/0/0\n description [edge] ISP\n ip address 192.0.2.2 255.255.255.252\n",
    ),
    (
        "NCC-EDGE-001",
        FAIL,
        "cdp on",
        "interface Gi0/0/0\n description [edge] ISP\n ip address 192.0.2.2 255.255.255.252\n",
    ),
    (
        "NCC-EDGE-001",
        NOT_APPLICABLE,
        "no edge ports",
        "interface Gi0/0/1\n description [lan]\n ip address 10.0.0.1 255.255.255.0\n",
    ),
    (
        "NCC-EDGE-002",
        PASS,
        "acl",
        "interface Gi0/0/0\n description [edge] ISP\n ip address dhcp\n ip access-group EDGE-IN in\n",
    ),
    (
        "NCC-EDGE-002",
        PASS,
        "zbf",
        "interface Gi0/0/0\n description [edge] ISP\n ip address dhcp\n zone-member security OUTSIDE\n",
    ),
    (
        "NCC-EDGE-002",
        FAIL,
        "outbound acl only",
        "interface Gi0/0/0\n description [edge] ISP\n ip address dhcp\n ip access-group EDGE-OUT out\n",
    ),
    ("NCC-RTR-001", PASS, "disabled", "no ip source-route\n"),
    ("NCC-RTR-001", FAIL, "not disabled", "ip cef\n"),
    ("NCC-RTR-001", NOT_APPLICABLE, "switch", SWITCH),
]


@pytest.mark.parametrize(("rule_id", "expected", "name", "config"), CASES, ids=[f"{c[0]}-{c[2]}" for c in CASES])
def test_rule(run_rule, rule_id: str, expected: str, name: str, config: str) -> None:
    result = run_rule(rule_id, config)
    assert result.status == expected, [f.message for f in result.findings]
    if expected == FAIL:
        assert result.findings
        assert all(f.rule_id == rule_id for f in result.findings)


def test_every_rule_has_pass_and_fail_case(baseline) -> None:
    covered = {(c[0], c[1]) for c in CASES}
    missing = [r.id for r in baseline if (r.id, PASS) not in covered or (r.id, FAIL) not in covered]
    assert not missing, f"rules without both pass and fail fixtures: {missing}"


def test_baseline_has_at_least_15_rules(baseline) -> None:
    assert len(baseline) >= 15
    assert len({r.id for r in baseline}) == len(baseline)


def test_interface_findings_point_at_the_interface(run_rule) -> None:
    result = run_rule("NCC-L2-003", SWITCH + "interface Gi1/0/7\n switchport mode access\n")
    (finding,) = result.findings
    assert finding.section == "interface Gi1/0/7"
    assert finding.line_no is not None
