from __future__ import annotations

import pytest

from netcompliance.drift import (
    GLOBAL,
    TemplateError,
    compare_text,
    compare_to_golden,
    format_drift_text,
    render_template,
)
from netcompliance.parser import parse_config

from .conftest import cfg

BASE = cfg(
    """
    hostname r1
    ntp server 10.0.0.1
    ntp server 10.0.0.2
    ntp clock-period 36028797
    interface Gi0/1
     description [user] desk
     switchport mode access
     switchport access vlan 20
    interface Gi0/2
     shutdown
    ip access-list extended EDGE-IN
     10 permit tcp any host 192.0.2.10 eq 443
     20 deny ip any any log
    access-list 10 permit 10.0.0.0 0.0.0.255
    access-list 10 deny any
    """
)


def by_section(report):
    return {c.section: c for c in report.changes}


def test_identical_configs_have_no_drift() -> None:
    report = compare_text(BASE, BASE)
    assert not report.has_drift
    assert "No drift" in format_drift_text(report)


def test_reordering_global_lines_and_interface_children_is_not_drift() -> None:
    shuffled = BASE.replace("ntp server 10.0.0.1\nntp server 10.0.0.2", "ntp server 10.0.0.2\nntp server 10.0.0.1")
    shuffled = shuffled.replace(
        " switchport mode access\n switchport access vlan 20", " switchport access vlan 20\n switchport mode access"
    )
    assert not compare_text(BASE, shuffled).has_drift


def test_volatile_lines_are_ignored() -> None:
    assert not compare_text(BASE, BASE.replace("36028797", "36028800")).has_drift


def test_interface_blocks_compared_as_units() -> None:
    new = BASE.replace(" switchport access vlan 20", " switchport access vlan 30")
    change = by_section(compare_text(BASE, new))["interface Gi0/1"]
    assert change.kind == "changed"
    assert change.added == ["switchport access vlan 30"]
    assert change.removed == ["switchport access vlan 20"]


def test_added_and_removed_sections() -> None:
    new = BASE.replace("interface Gi0/2\n shutdown\n", "") + "interface Gi0/3\n description new\n"
    changes = by_section(compare_text(BASE, new))
    assert changes["interface Gi0/2"].kind == "removed"
    assert changes["interface Gi0/2"].removed == ["shutdown"]
    assert changes["interface Gi0/3"].kind == "added"
    summary = compare_text(BASE, new).summary()
    assert summary["sections_added"] == 1 and summary["sections_removed"] == 1


def test_acl_order_matters() -> None:
    swapped = BASE.replace(
        " 10 permit tcp any host 192.0.2.10 eq 443\n 20 deny ip any any log",
        " 20 deny ip any any log\n 10 permit tcp any host 192.0.2.10 eq 443",
    )
    change = by_section(compare_text(BASE, swapped))["ip access-list extended EDGE-IN"]
    assert change.ordered
    assert change.added and change.removed


def test_numbered_acl_lines_grouped_and_ordered() -> None:
    swapped = BASE.replace(
        "access-list 10 permit 10.0.0.0 0.0.0.255\naccess-list 10 deny any",
        "access-list 10 deny any\naccess-list 10 permit 10.0.0.0 0.0.0.255",
    )
    changes = by_section(compare_text(BASE, swapped))
    assert set(changes) == {"access-list 10"}
    assert changes["access-list 10"].ordered


def test_global_line_changes() -> None:
    new = BASE.replace("hostname r1", "hostname r2")
    change = by_section(compare_text(BASE, new))[GLOBAL]
    assert change.added == ["hostname r2"] and change.removed == ["hostname r1"]


def test_duplicate_lines_count_as_multiset() -> None:
    old = "logging host 1.1.1.1\n"
    new = "logging host 1.1.1.1\nlogging host 1.1.1.1\n"
    assert compare_text(old, new).changes[0].added == ["logging host 1.1.1.1"]


def test_banner_change_detected() -> None:
    old = "banner motd ^C\nHello\n^C\n"
    new = "banner motd ^C\nGoodbye\n^C\n"
    change = by_section(compare_text(old, new))["banner motd"]
    assert change.removed == ["Hello"] and change.added == ["Goodbye"]


def test_nested_sections_keep_depth() -> None:
    old = "router bgp 1\n address-family ipv4\n  neighbor 1.1.1.1 activate\n"
    new = "router bgp 1\n address-family ipv4\n  neighbor 2.2.2.2 activate\n"
    change = by_section(compare_text(old, new))["router bgp 1"]
    assert change.added == [" neighbor 2.2.2.2 activate"]


def test_secrets_redacted_by_default_but_change_still_detected() -> None:
    old, new = "enable secret 9 $9$aaa\n", "enable secret 9 $9$bbb\n"
    report = compare_text(old, new)
    assert report.changes[0].added == ["enable secret 9 <redacted>"]
    shown = compare_text(old, new, redact_secrets=False)
    assert shown.changes[0].added == ["enable secret 9 $9$bbb"]


def test_text_and_dict_output() -> None:
    new = BASE.replace("hostname r1", "hostname r2")
    report = compare_text(BASE, new, left="before.cfg", right="after.cfg")
    text = format_drift_text(report)
    assert text.startswith("--- before.cfg\n+++ after.cfg\n")
    assert "- hostname r1" in text and "+ hostname r2" in text
    data = report.to_dict()
    assert data["has_drift"] is True and data["summary"]["lines_added"] == 1


TEMPLATE = cfg(
    """
    hostname {{ hostname }}
    service password-encryption
    {% for s in ntp %}
    ntp server {{ s }}
    {% endfor %}
    interface {{ uplink }}
     switchport trunk native vlan 999
     switchport mode trunk
    """
)


def test_render_template_strict_variables() -> None:
    assert "ntp server 1.1.1.1" in render_template(TEMPLATE, {"hostname": "a", "ntp": ["1.1.1.1"], "uplink": "Gi1"})
    with pytest.raises(TemplateError, match="variable missing"):
        render_template(TEMPLATE, {"hostname": "a"})
    with pytest.raises(TemplateError, match="syntax error"):
        render_template("{% for %}", {})


def test_golden_reports_missing_only_by_default() -> None:
    actual = parse_config(
        "hostname sw1\nntp server 1.1.1.1\nlogging host 9.9.9.9\n"
        "interface Gi1/0/48\n switchport mode trunk\n description extra\n"
    )
    variables = {"hostname": "sw1", "ntp": ["1.1.1.1", "2.2.2.2"], "uplink": "Gi1/0/48"}
    report = compare_to_golden(TEMPLATE, variables, actual, device_name="sw1.cfg", template_name="t.j2")
    changes = by_section(report)
    assert changes[GLOBAL].removed == ["service password-encryption", "ntp server 2.2.2.2"]
    assert changes[GLOBAL].added == []
    assert changes["interface Gi1/0/48"].removed == ["switchport trunk native vlan 999"]
    assert report.mode == "golden"
    assert "section" not in "".join(c.kind for c in report.changes if c.kind == "added")

    strict = compare_to_golden(TEMPLATE, variables, actual, strict=True)
    strict_changes = by_section(strict)
    assert "description extra" in strict_changes["interface Gi1/0/48"].added
    assert "logging host 9.9.9.9" in strict_changes[GLOBAL].added


def test_golden_missing_section_and_pass() -> None:
    variables = {"hostname": "sw1", "ntp": [], "uplink": "Gi1/0/48"}
    report = compare_to_golden(TEMPLATE, variables, parse_config("hostname sw1\nservice password-encryption\n"))
    assert by_section(report)["interface Gi1/0/48"].kind == "removed"
    assert "section missing" in format_drift_text(report)
    rendered = render_template(TEMPLATE, variables)
    assert not compare_to_golden(TEMPLATE, variables, parse_config(rendered)).has_drift
