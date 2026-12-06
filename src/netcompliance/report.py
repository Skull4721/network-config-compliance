"""Render audit and drift results as JSON, CSV, HTML and console text."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

import jinja2

from . import __version__
from .drift import DriftReport
from .engine import FAIL, PASS, WAIVED, DeviceResult, FleetResult
from .rules import SEVERITIES

_ENV = jinja2.Environment(
    loader=jinja2.PackageLoader("netcompliance", "templates"),
    autoescape=jinja2.select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")


def device_to_dict(dr: DeviceResult) -> dict[str, Any]:
    return {
        "name": dr.device.name,
        "source": dr.device.source,
        "device_type": dr.device.device_type,
        "score": dr.score,
        "failed_rules_by_severity": dr.counts(),
        "rule_status": dr.status_counts(),
        "results": [
            {
                "rule_id": r.rule.id,
                "title": r.rule.title,
                "severity": r.rule.severity,
                "status": r.status,
                "waiver_reason": r.waiver_reason,
                "findings": [
                    {
                        "message": f.message,
                        "section": f.section,
                        "line": f.line_no,
                        "remediation": f.remediation(r.rule),
                    }
                    for f in r.findings
                ],
            }
            for r in dr.results
        ],
        "fix_script": dr.fix_script(),
    }


def fleet_to_dict(fleet: FleetResult, generated_at: str | None = None) -> dict[str, Any]:
    return {
        "tool": "network-config-compliance",
        "version": __version__,
        "generated_at": generated_at or _now(),
        "fleet": {
            "score": fleet.score,
            "devices": len(fleet.devices),
            "failed_rules_by_severity": fleet.counts(),
            "worst_severity": fleet.worst_severity(),
        },
        "devices": [device_to_dict(d) for d in fleet.devices],
    }


def to_json(fleet: FleetResult, generated_at: str | None = None) -> str:
    return json.dumps(fleet_to_dict(fleet, generated_at), indent=2) + "\n"


CSV_FIELDS = [
    "device",
    "source",
    "device_type",
    "rule_id",
    "severity",
    "status",
    "title",
    "section",
    "line",
    "message",
    "remediation",
]


def to_csv(fleet: FleetResult) -> str:
    """One row per finding (failed or waived). Remediation commands are joined with newlines."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for dr in fleet.devices:
        for r in dr.results:
            if r.status not in (FAIL, WAIVED):
                continue
            for f in r.findings:
                writer.writerow(
                    {
                        "device": dr.device.name,
                        "source": dr.device.source,
                        "device_type": dr.device.device_type,
                        "rule_id": r.rule.id,
                        "severity": r.rule.severity,
                        "status": r.status,
                        "title": r.rule.title,
                        "section": f.section or "",
                        "line": f.line_no or "",
                        "message": f.message,
                        "remediation": "\n".join(f.remediation(r.rule)),
                    }
                )
    return buf.getvalue()


def score_band(score: float) -> str:
    if score >= 90:
        return "good"
    if score >= 70:
        return "fair"
    return "poor"


def to_html(fleet: FleetResult, generated_at: str | None = None, title: str = "Network compliance report") -> str:
    template = _ENV.get_template("report.html.j2")
    return template.render(
        title=title,
        fleet=fleet,
        generated_at=generated_at or _now(),
        version=__version__,
        severities=SEVERITIES,
        band=score_band,
        FAIL=FAIL,
        PASS=PASS,
        WAIVED=WAIVED,
    )


def drift_to_html(report: DriftReport, generated_at: str | None = None) -> str:
    template = _ENV.get_template("drift.html.j2")
    return template.render(report=report, generated_at=generated_at or _now(), version=__version__)


def to_text(fleet: FleetResult, verbose: bool = False) -> str:
    """Compact console summary."""
    lines = []
    width = max([len(d.device.name) for d in fleet.devices] + [6])
    header = f"{'DEVICE':<{width}}  {'TYPE':<8} {'SCORE':>6}  CRIT HIGH  MED  LOW"
    lines.append(header)
    lines.append("-" * len(header))
    for d in fleet.devices:
        c = d.counts()
        lines.append(
            f"{d.device.name:<{width}}  {d.device.device_type:<8} {d.score:>5.1f}%  "
            f"{c['critical']:>4} {c['high']:>4} {c['medium']:>4} {c['low']:>4}"
        )
        if verbose:
            for r in d.results:
                if r.status == FAIL:
                    lines.append(
                        f"    [{r.rule.severity.upper():<8}] {r.rule.id} {r.rule.title} ({len(r.findings)} finding(s))"
                    )
    c = fleet.counts()
    lines.append("-" * len(header))
    lines.append(
        f"{'FLEET':<{width}}  {str(len(fleet.devices)) + ' dev':<8} {fleet.score:>5.1f}%  "
        f"{c['critical']:>4} {c['high']:>4} {c['medium']:>4} {c['low']:>4}"
    )
    return "\n".join(lines) + "\n"
