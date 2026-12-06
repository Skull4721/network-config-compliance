from __future__ import annotations

from pathlib import Path

import pytest

from netcompliance.redact import redact
from netcompliance.rules import RuleError, load_rules, load_rules_text, rule_from_dict

VALID = {
    "id": "ORG-001",
    "title": "t",
    "severity": "low",
    "description": "d",
    "remediation": "do x",
    "check": {"type": "global_present", "pattern": "^x$"},
}

ONE_LINE_RULE = (
    "- {id: %s, title: t, severity: low, description: d, remediation: x, check: {type: global_present, pattern: x}}\n"
)


def with_(**kw):
    data = dict(VALID)
    data.update(kw)
    return data


def test_valid_rule_normalises_fields() -> None:
    rule = rule_from_dict(with_(severity="LOW", description="multi\n   line   text"))
    assert rule.severity == "low"
    assert rule.description == "multi line text"
    assert rule.remediation == ("do x",)
    assert rule.weight == 1


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (with_(id="bad id"), "invalid or missing rule id"),
        ({k: v for k, v in VALID.items() if k != "title"}, "missing 'title'"),
        (with_(severity="urgent"), "severity must be one of"),
        (with_(applies_to=["switch"]), "'applies_to' must be a mapping"),
        (with_(remediation=[]), "at least one remediation"),
        (with_(remediation=[1, 2]), "must be a string or list of strings"),
        (with_(check="global_present"), "must be a mapping with a 'type'"),
        (with_(check={"type": "magic"}), "unknown check type"),
        (with_(check={"type": "global_absent"}), "needs 'pattern'"),
        (with_(check={"type": "section", "require": ["x"]}), "needs 'parent'"),
        (with_(check={"type": "interface"}), "needs at least one of"),
        (with_(check={"type": "global_present", "pattern": "(unclosed"}), "bad regex"),
        (with_(check={"type": "exec_timeout", "parent": "^line", "max_minutes": "ten"}), "max_minutes"),
        (with_(applies_to={"when_present": "["}), "bad regex"),
    ],
)
def test_invalid_rules(data, message: str) -> None:
    with pytest.raises(RuleError, match=message):
        rule_from_dict(data)


def test_load_rules_text_formats() -> None:
    assert (
        len(
            load_rules_text(
                "rules:\n  - id: A-1\n    title: t\n    severity: low\n    description: d\n"
                "    remediation: x\n    check: {type: global_present, pattern: x}\n"
            )
        )
        == 1
    )
    with pytest.raises(RuleError, match="must contain a list"):
        load_rules_text("just a string")
    dup = ONE_LINE_RULE % "A-1"
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules_text(dup + dup)


def test_load_rules_from_files_and_cross_file_duplicates(tmp_path: Path) -> None:
    body = ONE_LINE_RULE
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    a.write_text(body % "A-1")
    b.write_text(body % "B-1")
    assert [r.id for r in load_rules([a, b])] == ["A-1", "B-1"]
    b.write_text(body % "A-1")
    with pytest.raises(RuleError, match="across files"):
        load_rules([a, b])


def test_builtin_baseline_loads() -> None:
    rules = load_rules()
    assert all(r.remediation for r in rules)
    assert {r.severity for r in rules} == {"critical", "high", "medium", "low"}


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("enable secret 9 $9$abc$def", "enable secret 9 <redacted>"),
        ("enable password Branch2019!", "enable password <redacted>"),
        ("username a privilege 15 password 7 0822", "username a privilege 15 password 7 <redacted>"),
        ("password 7 0822455D0A16", "password 7 <redacted>"),
        ("key 7 1511021F07257A767B", "key 7 <redacted>"),
        ("ip ospf message-digest-key 1 md5 7 0703204E", "ip ospf message-digest-key 1 md5 7 <redacted>"),
        ("neighbor 1.1.1.1 password 7 104D00", "neighbor 1.1.1.1 password 7 <redacted>"),
        ("snmp-server community Xr7 RO 10", "snmp-server community <redacted> RO 10"),
        ("snmp-server community public RO", "snmp-server community public RO"),
        ("snmp-server host 10.0.0.1 version 2c Xr7", "snmp-server host 10.0.0.1 version 2c <redacted>"),
        ("snmp-server host 10.0.0.1 version 3 priv nmsuser", "snmp-server host 10.0.0.1 version 3 priv nmsuser"),
        ("key-string 7 ABCD", "key-string 7 <redacted>"),
        ("crypto isakmp key 0 SuperSecret address 0.0.0.0", "crypto isakmp key 0 <redacted> address 0.0.0.0"),
        ("pre-shared-key local 6 AbCd", "pre-shared-key local 6 <redacted>"),
        ("hostname r1", "hostname r1"),
    ],
)
def test_redact(line: str, expected: str) -> None:
    assert redact(line) == expected
