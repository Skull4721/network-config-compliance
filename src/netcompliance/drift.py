"""Section-aware configuration drift.

Two configs are compared as sets of sections, not as flat text:

* top-level lines without children ("global lines") are compared as a multiset,
  so reordering ``ntp server`` lines is not drift;
* every section (``interface X``, ``router ospf 1``, ``line vty 0 4`` ...) is
  compared as a unit, keyed by its header line;
* sections where order changes behaviour (named ACLs, numbered ``access-list``
  lines, prefix lists) are compared as sequences.

A golden template is a Jinja2-rendered config. Comparing a device against it
reports what the template requires but the device lacks; ``strict`` also reports
lines the device has inside sections the template defines.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import jinja2

from .parser import Block, ParsedConfig, parse_config
from .redact import redact

GLOBAL = "(global)"
DEFAULT_IGNORE = (r"^ntp clock-period ",)
_ORDERED_SECTION = re.compile(r"^(ip(v6)? access-list |mac access-list )")
_NUMBERED_ACL = re.compile(r"^(access-list \S+|ip prefix-list \S+) ")


@dataclass
class SectionDiff:
    section: str
    kind: str  # "added", "removed" or "changed"
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    ordered: bool = False


@dataclass
class DriftReport:
    left: str
    right: str
    changes: list[SectionDiff]
    mode: str = "compare"  # "compare" or "golden"

    @property
    def has_drift(self) -> bool:
        return bool(self.changes)

    def summary(self) -> dict[str, int]:
        return {
            "sections_added": sum(1 for c in self.changes if c.kind == "added"),
            "sections_removed": sum(1 for c in self.changes if c.kind == "removed"),
            "sections_changed": sum(1 for c in self.changes if c.kind == "changed"),
            "lines_added": sum(len(c.added) for c in self.changes),
            "lines_removed": sum(len(c.removed) for c in self.changes),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "left": self.left,
            "right": self.right,
            "mode": self.mode,
            "has_drift": self.has_drift,
            "summary": self.summary(),
            "changes": [
                {"section": c.section, "kind": c.kind, "added": c.added, "removed": c.removed, "ordered": c.ordered}
                for c in self.changes
            ],
        }


def _body(block: Block) -> list[str]:
    """Lines under a section, nested lines indented one space per level."""
    if block.banner_text is not None:
        return block.banner_text.split("\n")
    return [" " * (depth - 1) + b.text for depth, b in block.iter_lines() if depth > 0]


def _sectionize(config: ParsedConfig, ignore: tuple[str, ...]) -> dict[str, tuple[list[str], bool]]:
    """Map section key -> (body lines, ordered?)."""
    ignore_rx = [re.compile(p) for p in ignore]

    def keep(line: str) -> bool:
        return not any(rx.search(line.strip()) for rx in ignore_rx)

    out: dict[str, tuple[list[str], bool]] = {GLOBAL: ([], False)}
    for block in config.blocks:
        if not keep(block.text):
            continue
        numbered = _NUMBERED_ACL.match(block.text)
        if numbered and not block.children:
            key = numbered.group(1)
            lines, _ = out.setdefault(key, ([], True))
            lines.append(block.text)
            continue
        if not block.children and block.banner_text is None:
            out[GLOBAL][0].append(block.text)
            continue
        lines, _ = out.setdefault(block.text, ([], bool(_ORDERED_SECTION.match(block.text))))
        lines.extend(line for line in _body(block) if keep(line))
    return out


def _multiset_diff(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    old_c, new_c = Counter(old), Counter(new)
    added = [line for line in new if new_c[line] - old_c.get(line, 0) > 0]
    removed = [line for line in old if old_c[line] - new_c.get(line, 0) > 0]
    # Counter arithmetic keeps duplicates; dedupe preserving order of appearance.
    return list(dict.fromkeys(added)), list(dict.fromkeys(removed))


def _ordered_diff(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    added: list[str] = []
    removed: list[str] = []
    matcher = difflib.SequenceMatcher(a=old, b=new, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("replace", "delete"):
            removed.extend(old[i1:i2])
        if tag in ("replace", "insert"):
            added.extend(new[j1:j2])
    return added, removed


def compare_configs(
    old: ParsedConfig,
    new: ParsedConfig,
    left: str = "old",
    right: str = "new",
    ignore: tuple[str, ...] = DEFAULT_IGNORE,
    redact_secrets: bool = True,
) -> DriftReport:
    """Diff ``old`` -> ``new``. ``added`` lines exist only in ``new``.

    Lines are compared with their real values, so a changed password still shows
    as drift; with ``redact_secrets`` the values are masked in the output.
    """
    a, b = _sectionize(old, ignore), _sectionize(new, ignore)
    changes: list[SectionDiff] = []
    for key in list(a) + [k for k in b if k not in a]:
        if key not in b:
            changes.append(SectionDiff(key, "removed", removed=list(a[key][0]), ordered=a[key][1]))
            continue
        if key not in a:
            changes.append(SectionDiff(key, "added", added=list(b[key][0]), ordered=b[key][1]))
            continue
        ordered = a[key][1] or b[key][1]
        differ = _ordered_diff if ordered else _multiset_diff
        added, removed = differ(a[key][0], b[key][0])
        if added or removed:
            changes.append(SectionDiff(key, "changed", added=added, removed=removed, ordered=ordered))
    if redact_secrets:
        for change in changes:
            change.added = [redact(line) for line in change.added]
            change.removed = [redact(line) for line in change.removed]
    return DriftReport(left=left, right=right, changes=changes)


def compare_text(old_text: str, new_text: str, left: str = "old", right: str = "new", **kwargs: Any) -> DriftReport:
    return compare_configs(parse_config(old_text), parse_config(new_text), left, right, **kwargs)


class TemplateError(ValueError):
    """Raised when a golden template cannot be rendered."""


def render_template(template_text: str, variables: dict[str, Any]) -> str:
    # Output is router config text, not HTML, so HTML autoescaping would corrupt it.
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True, autoescape=False)  # noqa: S701
    try:
        return env.from_string(template_text).render(**variables)
    except jinja2.UndefinedError as exc:
        raise TemplateError(f"template variable missing: {exc.message}") from exc
    except jinja2.TemplateSyntaxError as exc:
        raise TemplateError(f"template syntax error on line {exc.lineno}: {exc.message}") from exc


def compare_to_golden(
    template_text: str,
    variables: dict[str, Any],
    actual: ParsedConfig,
    device_name: str = "device",
    template_name: str = "golden",
    strict: bool = False,
    redact_secrets: bool = True,
) -> DriftReport:
    """Report what the rendered golden config requires but ``actual`` lacks.

    In the returned report, ``removed`` lines are required by the template and
    missing from the device; ``added`` lines (strict mode only) are extra lines
    inside sections the template defines.
    """
    golden = parse_config(render_template(template_text, variables))
    full = compare_configs(golden, actual, left=template_name, right=device_name, redact_secrets=redact_secrets)
    kept: list[SectionDiff] = []
    for change in full.changes:
        if change.kind == "added":
            continue  # a section the template says nothing about
        if not strict:
            change.added = []
        if change.added or change.removed:
            kept.append(change)
    return DriftReport(left=template_name, right=device_name, changes=kept, mode="golden")


def format_drift_text(report: DriftReport) -> str:
    """Human-readable drift output similar to a unified diff, grouped by section."""
    if not report.has_drift:
        return f"No drift: {report.right} matches {report.left}.\n"
    out = [f"--- {report.left}", f"+++ {report.right}"]
    for change in report.changes:
        label = {"added": "new section", "removed": "section removed", "changed": "changed"}[change.kind]
        if report.mode == "golden" and change.kind == "removed":
            label = "section missing"
        suffix = " (order-sensitive)" if change.ordered else ""
        out.append(f"@@ {change.section} [{label}]{suffix}")
        out.extend(f"- {line}" for line in change.removed)
        out.extend(f"+ {line}" for line in change.added)
    s = report.summary()
    out.append(
        f"{s['sections_changed']} changed, {s['sections_added']} added, {s['sections_removed']} removed "
        f"section(s); +{s['lines_added']} / -{s['lines_removed']} line(s)"
    )
    return "\n".join(out) + "\n"
