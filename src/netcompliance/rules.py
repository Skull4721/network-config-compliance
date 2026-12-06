"""Load and validate compliance rules from YAML."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_WEIGHT = {"critical": 10, "high": 5, "medium": 3, "low": 1}
CHECK_TYPES = ("global_present", "global_absent", "section", "interface", "exec_timeout")
_ID = re.compile(r"^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$")


class RuleError(ValueError):
    """Raised when a rule file is invalid."""


@dataclass(frozen=True)
class AppliesTo:
    device_types: tuple[str, ...] = ()
    interface_roles: tuple[str, ...] = ()
    exclude_roles: tuple[str, ...] = ()
    when_present: str | None = None

    def matches_device(self, device_type: str) -> bool:
        return not self.device_types or device_type in self.device_types


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: tuple[str, ...]
    check: dict[str, Any]
    applies_to: AppliesTo = field(default_factory=AppliesTo)
    references: tuple[str, ...] = ()

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]


def _as_tuple(value: Any, what: str, rule_id: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise RuleError(f"{rule_id}: '{what}' must be a string or list of strings")


def _compile_all(patterns: list[str], rule_id: str) -> None:
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise RuleError(f"{rule_id}: bad regex {pattern!r}: {exc}") from exc


def _validate_check(check: Any, rule_id: str) -> dict[str, Any]:
    if not isinstance(check, dict) or "type" not in check:
        raise RuleError(f"{rule_id}: 'check' must be a mapping with a 'type'")
    ctype = check["type"]
    if ctype not in CHECK_TYPES:
        raise RuleError(f"{rule_id}: unknown check type {ctype!r} (expected one of {', '.join(CHECK_TYPES)})")
    patterns: list[str] = []
    for key in ("pattern", "parent", "unless_global"):
        if key in check:
            patterns.append(str(check[key]))
    for key in ("require", "require_any", "forbid"):
        patterns.extend(_as_tuple(check.get(key), key, rule_id))
    _compile_all(patterns, rule_id)
    if ctype in ("global_present", "global_absent") and "pattern" not in check:
        raise RuleError(f"{rule_id}: {ctype} needs 'pattern'")
    if ctype in ("section", "exec_timeout") and "parent" not in check:
        raise RuleError(f"{rule_id}: {ctype} needs 'parent'")
    if ctype in ("section", "interface") and not any(k in check for k in ("require", "require_any", "forbid")):
        raise RuleError(f"{rule_id}: {ctype} needs at least one of require/require_any/forbid")
    if ctype == "exec_timeout" and not isinstance(check.get("max_minutes", 10), int | float):
        raise RuleError(f"{rule_id}: max_minutes must be a number")
    return dict(check)


def rule_from_dict(data: dict[str, Any]) -> Rule:
    rule_id = str(data.get("id", "")).strip()
    if not _ID.match(rule_id):
        raise RuleError(f"invalid or missing rule id: {rule_id!r}")
    for key in ("title", "severity", "description", "check"):
        if key not in data:
            raise RuleError(f"{rule_id}: missing '{key}'")
    severity = str(data["severity"]).lower()
    if severity not in SEVERITIES:
        raise RuleError(f"{rule_id}: severity must be one of {', '.join(SEVERITIES)}")
    raw_applies = data.get("applies_to") or {}
    if not isinstance(raw_applies, dict):
        raise RuleError(f"{rule_id}: 'applies_to' must be a mapping")
    when_present = raw_applies.get("when_present")
    if when_present:
        _compile_all([when_present], rule_id)
    applies = AppliesTo(
        device_types=_as_tuple(raw_applies.get("device_types"), "device_types", rule_id),
        interface_roles=_as_tuple(raw_applies.get("interface_roles"), "interface_roles", rule_id),
        exclude_roles=_as_tuple(raw_applies.get("exclude_roles"), "exclude_roles", rule_id),
        when_present=when_present,
    )
    remediation = _as_tuple(data.get("remediation"), "remediation", rule_id)
    if not remediation:
        raise RuleError(f"{rule_id}: at least one remediation command is required")
    return Rule(
        id=rule_id,
        title=str(data["title"]).strip(),
        severity=severity,
        category=str(data.get("category", "general")),
        description=" ".join(str(data["description"]).split()),
        remediation=remediation,
        check=_validate_check(data["check"], rule_id),
        applies_to=applies,
        references=_as_tuple(data.get("references"), "references", rule_id),
    )


def load_rules_text(text: str) -> list[Rule]:
    data = yaml.safe_load(text)
    if isinstance(data, dict):
        data = data.get("rules")
    if not isinstance(data, list):
        raise RuleError("rule file must contain a list of rules (or a 'rules:' key)")
    rules = [rule_from_dict(item) for item in data]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"duplicate rule id {rule.id}")
        seen.add(rule.id)
    return rules


def load_rules(paths: list[Path] | None = None) -> list[Rule]:
    """Load the built-in baseline, or the given rule files (merged in order)."""
    if not paths:
        text = resources.files("netcompliance").joinpath("rules/baseline.yaml").read_text(encoding="utf-8")
        return load_rules_text(text)
    rules: list[Rule] = []
    for path in paths:
        rules.extend(load_rules_text(path.read_text(encoding="utf-8")))
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise RuleError(f"duplicate rule ids across files: {', '.join(sorted(dupes))}")
    return rules
