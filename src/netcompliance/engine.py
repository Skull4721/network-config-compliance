"""Evaluate rules against devices. Pure functions: no file or network I/O."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .model import Device, Interface
from .parser import Block
from .redact import redact
from .rules import SEVERITIES, Rule

PASS, FAIL, NOT_APPLICABLE, WAIVED = "pass", "fail", "not_applicable", "waived"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    section: str | None = None
    line_no: int | None = None

    def remediation(self, rule: Rule) -> list[str]:
        """Exact commands to fix this finding, entered from global config mode."""
        if self.section:
            return [self.section, *(f" {cmd}" for cmd in rule.remediation), " exit"]
        return list(rule.remediation)


@dataclass
class RuleResult:
    rule: Rule
    status: str
    findings: list[Finding] = field(default_factory=list)
    waiver_reason: str | None = None

    def remediation_blocks(self) -> list[list[str]]:
        """One remediation block per affected section (or one global block), without repeats."""
        blocks: list[list[str]] = []
        seen: set[str | None] = set()
        for f in self.findings:
            if f.section in seen:
                continue
            seen.add(f.section)
            blocks.append(f.remediation(self.rule))
        return blocks


@dataclass
class DeviceResult:
    device: Device
    results: list[RuleResult]

    @property
    def score(self) -> float:
        return score_results(self.results)

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.results if r.status == FAIL for f in r.findings]

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for r in self.results:
            if r.status == FAIL:
                out[r.rule.severity] += 1
        return out

    def status_counts(self) -> dict[str, int]:
        out = {PASS: 0, FAIL: 0, NOT_APPLICABLE: 0, WAIVED: 0}
        for r in self.results:
            out[r.status] += 1
        return out

    def fix_script(self) -> list[str]:
        """All remediation commands for this device, in rule order, without duplicates."""
        script: list[str] = []
        seen_global: set[str] = set()
        for r in self.results:
            if r.status != FAIL:
                continue
            for f, cmds in zip(_first_per_section(r.findings), r.remediation_blocks(), strict=True):
                if f.section:
                    script.extend(cmds)
                    continue
                for c in cmds:
                    if c not in seen_global:
                        seen_global.add(c)
                        script.append(c)
        return script


@dataclass
class FleetResult:
    devices: list[DeviceResult]

    @property
    def score(self) -> float:
        return score_results([r for d in self.devices for r in d.results])

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for d in self.devices:
            for k, v in d.counts().items():
                out[k] += v
        return out

    def worst_severity(self) -> str | None:
        counts = self.counts()
        for sev in SEVERITIES:
            if counts[sev]:
                return sev
        return None

    def rule_failure_counts(self) -> list[tuple[Rule, int]]:
        """Rules ordered by how many devices fail them (most first)."""
        tally: dict[str, tuple[Rule, int]] = {}
        for d in self.devices:
            for r in d.results:
                if r.status == FAIL:
                    rule, n = tally.get(r.rule.id, (r.rule, 0))
                    tally[r.rule.id] = (rule, n + 1)
        return sorted(tally.values(), key=lambda t: (-t[1], SEVERITIES.index(t[0].severity), t[0].id))


def _first_per_section(findings: list[Finding]) -> list[Finding]:
    seen: set[str | None] = set()
    out: list[Finding] = []
    for f in findings:
        if f.section not in seen:
            seen.add(f.section)
            out.append(f)
    return out


def score_results(results: Iterable[RuleResult]) -> float:
    """Severity-weighted share of applicable rules that pass, 0-100.

    Each rule counts once per device however many interfaces fail it, so a
    48-port switch is not punished 48 times for one template mistake.
    Waived and not-applicable rules are left out of both sides.
    """
    total = passed = 0
    for r in results:
        if r.status in (PASS, FAIL):
            total += r.rule.weight
            if r.status == PASS:
                passed += r.rule.weight
    return 100.0 if total == 0 else round(100.0 * passed / total, 1)


def _any(patterns: Iterable[str], lines: list[str]) -> bool:
    rxs = [re.compile(p) for p in patterns]
    return any(rx.search(line) for rx in rxs for line in lines)


def _patterns(check: dict, key: str) -> list[str]:
    value = check.get(key)
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def _block_problems(check: dict, lines: list[str]) -> list[str]:
    problems: list[str] = []
    for pattern in _patterns(check, "require"):
        if not _any([pattern], lines):
            problems.append(f"missing line matching /{pattern}/")
    any_of = _patterns(check, "require_any")
    if any_of and not _any(any_of, lines):
        problems.append("missing one of: " + ", ".join(f"/{p}/" for p in any_of))
    for pattern in _patterns(check, "forbid"):
        rx = re.compile(pattern)
        problems.extend(f"forbidden line present: '{redact(line)}'" for line in lines if rx.search(line))
    return problems


def _check_global_present(rule: Rule, device: Device) -> list[Finding]:
    rx = re.compile(rule.check["pattern"])
    hits = [line for line in device.global_lines() if rx.search(line)]
    need = int(rule.check.get("min_count", 1))
    if len(hits) >= need:
        return []
    msg = f"expected at least {need} global line(s) matching /{rx.pattern}/, found {len(hits)}"
    return [Finding(rule.id, rule.severity, msg)]


def _check_global_absent(rule: Rule, device: Device) -> list[Finding]:
    rx = re.compile(rule.check["pattern"])
    return [
        Finding(rule.id, rule.severity, f"line present: '{redact(b.text)}'", line_no=b.line_no)
        for b in device.config.blocks
        if rx.search(b.text)
    ]


def _sections(rule: Rule, device: Device) -> list[Block]:
    return device.config.find(rule.check["parent"])


def _check_section(rule: Rule, device: Device) -> list[Finding]:
    sections = _sections(rule, device)
    if not sections:
        if rule.check.get("if_missing", "fail") == "pass":
            return []
        return [Finding(rule.id, rule.severity, f"no section matching /{rule.check['parent']}/")]
    findings: list[Finding] = []
    for block in sections:
        for problem in _block_problems(rule.check, block.descendant_texts()):
            findings.append(Finding(rule.id, rule.severity, problem, section=block.text, line_no=block.line_no))
    return findings


def selected_interfaces(rule: Rule, device: Device) -> list[Interface]:
    check, applies = rule.check, rule.applies_to
    modes = _patterns(check, "modes")
    out: list[Interface] = []
    for intf in device.interfaces:
        if check.get("physical_only", True) and not intf.physical:
            continue
        if intf.shutdown and not check.get("include_shutdown", False):
            continue
        if modes and intf.mode not in modes:
            continue
        if applies.interface_roles and not intf.roles & set(applies.interface_roles):
            continue
        if applies.exclude_roles and intf.roles & set(applies.exclude_roles):
            continue
        out.append(intf)
    return out


def _check_interface(rule: Rule, device: Device) -> list[Finding]:
    unless = rule.check.get("unless_global")
    if unless and _any([unless], device.global_lines()):
        return []
    findings: list[Finding] = []
    for intf in selected_interfaces(rule, device):
        for problem in _block_problems(rule.check, intf.lines()):
            findings.append(
                Finding(rule.id, rule.severity, problem, section=intf.block.text, line_no=intf.block.line_no)
            )
    return findings


_EXEC_TIMEOUT = re.compile(r"^exec-timeout\s+(\d+)(?:\s+(\d+))?$")


def _check_exec_timeout(rule: Rule, device: Device) -> list[Finding]:
    limit = float(rule.check.get("max_minutes", 10))
    sections = _sections(rule, device)
    if not sections and rule.check.get("if_missing", "pass") == "fail":
        return [Finding(rule.id, rule.severity, f"no section matching /{rule.check['parent']}/")]
    findings: list[Finding] = []
    for block in sections:
        values = [m for m in (_EXEC_TIMEOUT.match(t) for t in block.child_texts()) if m]
        if not values:
            problem = "no explicit exec-timeout"
        else:
            minutes = int(values[-1].group(1)) + int(values[-1].group(2) or 0) / 60
            if minutes == 0:
                problem = "exec-timeout 0 disables the idle timeout"
            elif minutes > limit:
                problem = f"exec-timeout is {minutes:g} min, above the {limit:g} min limit"
            else:
                continue
        findings.append(Finding(rule.id, rule.severity, problem, section=block.text, line_no=block.line_no))
    return findings


_CHECKS = {
    "global_present": _check_global_present,
    "global_absent": _check_global_absent,
    "section": _check_section,
    "interface": _check_interface,
    "exec_timeout": _check_exec_timeout,
}


def evaluate_rule(rule: Rule, device: Device) -> RuleResult:
    if not rule.applies_to.matches_device(device.device_type):
        return RuleResult(rule, NOT_APPLICABLE)
    when = rule.applies_to.when_present
    if when and not _any([when], device.global_lines()):
        return RuleResult(rule, NOT_APPLICABLE)
    if rule.check["type"] == "interface" and not selected_interfaces(rule, device):
        return RuleResult(rule, NOT_APPLICABLE)
    findings = _CHECKS[rule.check["type"]](rule, device)
    if rule.id in device.waivers:
        return RuleResult(rule, WAIVED, findings, waiver_reason=device.waivers[rule.id])
    return RuleResult(rule, FAIL if findings else PASS, findings)


def audit_device(device: Device, rules: list[Rule]) -> DeviceResult:
    return DeviceResult(device, [evaluate_rule(rule, device) for rule in rules])


def audit_fleet(devices: list[Device], rules: list[Rule]) -> FleetResult:
    return FleetResult([audit_device(d, rules) for d in devices])
