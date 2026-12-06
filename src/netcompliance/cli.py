"""Command-line interface: ``ncc audit | drift | golden | rules | fetch``.

Exit codes (stable, for CI pipelines):
    0  passed: no failures at or above --fail-on, score at or above --min-score, no drift
    1  policy failure: findings at/above the threshold, score too low, or drift found
    2  usage or input error: bad arguments, unreadable config, invalid rule file
"""

from __future__ import annotations

import json
import os
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
import yaml

from . import __version__
from .drift import TemplateError, compare_configs, compare_to_golden, format_drift_text
from .engine import audit_fleet
from .fetch import FetchError, fetch_all, load_inventory
from .model import build_device, discover_configs
from .parser import ConfigParseError, parse_config
from .report import drift_to_html, to_csv, to_html, to_json, to_text
from .rules import SEVERITIES, RuleError, load_rules

EXIT_OK, EXIT_FAIL, EXIT_ERROR = 0, 1, 2

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Audit Cisco IOS-style configs against a security baseline and detect config drift.",
)


class FailOn(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    none = "none"


class OutFormat(StrEnum):
    text = "text"
    json = "json"
    csv = "csv"


class RulesFormat(StrEnum):
    table = "table"
    markdown = "markdown"
    json = "json"


def _error(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(EXIT_ERROR)


def _write(path: Path, content: str, label: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    typer.echo(f"{label} written to {path}", err=True)


def _version(value: bool) -> None:
    if value:
        typer.echo(f"network-config-compliance {__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback()
def main(
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")] = False,
) -> None:
    """Network configuration compliance and drift checker."""


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise _error(f"cannot read {path}: {exc.strerror or exc}") from exc


def display_names(a: Path, b: Path) -> tuple[str, str]:
    """File names for report headers; adds the parent folder when both names are the same."""
    if a.name != b.name:
        return a.name, b.name
    return f"{a.parent.name}/{a.name}", f"{b.parent.name}/{b.name}"


def policy_failed(counts: dict[str, int], score: float, fail_on: str, min_score: float) -> bool:
    """True when a severity at or above ``fail_on`` failed, or the score is below ``min_score``."""
    if score < min_score:
        return True
    if fail_on == "none":
        return False
    threshold = SEVERITIES.index(fail_on)
    return any(counts[sev] for sev in SEVERITIES[: threshold + 1])


@app.command()
def audit(
    target: Annotated[Path, typer.Argument(help="A config file or a folder of configs (.cfg/.conf/.txt/.ios).")],
    rules_file: Annotated[
        list[Path] | None, typer.Option("--rules", "-r", help="Rule YAML file(s). Default: built-in baseline.")
    ] = None,
    output_format: Annotated[
        OutFormat, typer.Option("--format", "-f", help="Format printed to stdout.")
    ] = OutFormat.text,
    html: Annotated[Path | None, typer.Option(help="Write an HTML report here.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Write a JSON report here.")] = None,
    csv_out: Annotated[Path | None, typer.Option("--csv", help="Write a CSV of findings here.")] = None,
    fail_on: Annotated[FailOn, typer.Option(help="Exit 1 if a rule of this severity or worse fails.")] = FailOn.high,
    min_score: Annotated[float, typer.Option(min=0, max=100, help="Exit 1 if the fleet score is below this.")] = 0.0,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="List failed rules per device.")] = False,
) -> None:
    """Audit one config or a folder of configs and report a compliance score."""
    try:
        rules = load_rules(rules_file or None)
    except (RuleError, OSError) as exc:
        raise _error(f"invalid rules: {exc}") from exc
    try:
        paths = discover_configs(target)
    except FileNotFoundError as exc:
        raise _error(str(exc)) from exc
    if not paths:
        raise _error(f"no config files found in {target}")
    devices = []
    for path in paths:
        try:
            devices.append(build_device(_read_text(path), source=path.name))
        except ConfigParseError as exc:
            raise _error(f"{path.name}: {exc}") from exc
    fleet = audit_fleet(devices, rules)

    if output_format is OutFormat.json:
        typer.echo(to_json(fleet), nl=False)
    elif output_format is OutFormat.csv:
        typer.echo(to_csv(fleet), nl=False)
    else:
        typer.echo(to_text(fleet, verbose=verbose), nl=False)
    if html:
        _write(html, to_html(fleet), "HTML report")
    if json_out:
        _write(json_out, to_json(fleet), "JSON report")
    if csv_out:
        _write(csv_out, to_csv(fleet), "CSV findings")

    if policy_failed(fleet.counts(), fleet.score, fail_on.value, min_score):
        typer.echo(f"FAIL: fleet score {fleet.score:.1f}% (fail-on={fail_on.value}, min-score={min_score:g})", err=True)
        raise typer.Exit(EXIT_FAIL)
    typer.echo(f"PASS: fleet score {fleet.score:.1f}%", err=True)


@app.command()
def drift(
    old: Annotated[Path, typer.Argument(help="Baseline config (for example the pre-change backup).")],
    new: Annotated[Path, typer.Argument(help="Config to compare (for example the post-change config).")],
    html: Annotated[Path | None, typer.Option(help="Write an HTML drift report here.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Write the drift as JSON here.")] = None,
    exit_zero: Annotated[bool, typer.Option(help="Exit 0 even when drift is found.")] = False,
    show_secrets: Annotated[
        bool, typer.Option(help="Show password hashes, keys and communities in the output.")
    ] = False,
) -> None:
    """Section-aware diff of two versions of a device config."""
    left, right = display_names(old, new)
    try:
        report = compare_configs(
            parse_config(_read_text(old)),
            parse_config(_read_text(new)),
            left=left,
            right=right,
            redact_secrets=not show_secrets,
        )
    except ConfigParseError as exc:
        raise _error(str(exc)) from exc
    typer.echo(format_drift_text(report), nl=False)
    if html:
        _write(html, drift_to_html(report), "HTML drift report")
    if json_out:
        _write(json_out, json.dumps(report.to_dict(), indent=2) + "\n", "JSON drift report")
    if report.has_drift and not exit_zero:
        raise typer.Exit(EXIT_FAIL)


def _parse_vars(vars_file: Path | None, pairs: list[str]) -> dict[str, object]:
    variables: dict[str, object] = {}
    if vars_file:
        loaded = yaml.safe_load(_read_text(vars_file)) or {}
        if not isinstance(loaded, dict):
            raise _error(f"{vars_file} must contain a mapping of variables")
        variables.update(loaded)
    for pair in pairs:
        if "=" not in pair:
            raise _error(f"--var expects key=value, got {pair!r}")
        key, value = pair.split("=", 1)
        variables[key.strip()] = value
    return variables


@app.command()
def golden(
    template: Annotated[Path, typer.Argument(help="Golden config template (Jinja2 syntax for variables).")],
    config: Annotated[Path, typer.Argument(help="Device config to check against the template.")],
    vars_file: Annotated[Path | None, typer.Option("--vars", help="YAML file with template variables.")] = None,
    var: Annotated[list[str] | None, typer.Option("--var", help="Extra variable as key=value. Repeatable.")] = None,
    strict: Annotated[bool, typer.Option(help="Also report extra lines inside template-defined sections.")] = False,
    show_secrets: Annotated[
        bool, typer.Option(help="Show password hashes, keys and communities in the output.")
    ] = False,
    html: Annotated[Path | None, typer.Option(help="Write an HTML report here.")] = None,
    json_out: Annotated[Path | None, typer.Option("--json", help="Write the result as JSON here.")] = None,
) -> None:
    """Check a device config against a golden template with variables."""
    variables = _parse_vars(vars_file, var or [])
    try:
        report = compare_to_golden(
            _read_text(template),
            variables,
            parse_config(_read_text(config)),
            device_name=config.name,
            template_name=template.name,
            strict=strict,
            redact_secrets=not show_secrets,
        )
    except (TemplateError, ConfigParseError) as exc:
        raise _error(str(exc)) from exc
    typer.echo(format_drift_text(report), nl=False)
    if html:
        _write(html, drift_to_html(report), "HTML golden report")
    if json_out:
        _write(json_out, json.dumps(report.to_dict(), indent=2) + "\n", "JSON golden report")
    if report.has_drift:
        raise typer.Exit(EXIT_FAIL)


@app.command("rules")
def list_rules(
    rules_file: Annotated[list[Path] | None, typer.Option("--rules", "-r", help="Rule YAML file(s).")] = None,
    output_format: Annotated[RulesFormat, typer.Option("--format", "-f")] = RulesFormat.table,
) -> None:
    """List the rules that an audit will run."""
    try:
        rules = load_rules(rules_file or None)
    except (RuleError, OSError) as exc:
        raise _error(f"invalid rules: {exc}") from exc
    if output_format is RulesFormat.json:
        payload = [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity,
                "category": r.category,
                "description": r.description,
                "remediation": list(r.remediation),
                "references": list(r.references),
                "device_types": list(r.applies_to.device_types),
                "interface_roles": list(r.applies_to.interface_roles),
            }
            for r in rules
        ]
        typer.echo(json.dumps(payload, indent=2))
    elif output_format is RulesFormat.markdown:
        typer.echo("| Rule | Severity | Applies to | Why it matters | Fix |")
        typer.echo("|---|---|---|---|---|")
        for r in rules:
            scope = ", ".join(r.applies_to.device_types) or "all"
            if r.applies_to.interface_roles:
                scope += " (" + ", ".join(f"[{x}]" for x in r.applies_to.interface_roles) + " ports)"
            fix = "<br>".join(f"`{c}`" for c in r.remediation)
            why = r.description.replace("|", "\\|")
            typer.echo(f"| **{r.id}** {r.title} | {r.severity} | {scope} | {why} | {fix} |")
    else:
        for r in rules:
            typer.echo(f"{r.id:<14} {r.severity:<9} {r.title}")
        typer.echo(f"{len(rules)} rules")


@app.command()
def fetch(
    inventory: Annotated[Path, typer.Argument(help="Inventory YAML: hosts: [{name, host, device_type, port}]")],
    out: Annotated[Path, typer.Option("--out", "-o", help="Folder to save configs in.")] = Path("configs"),
) -> None:
    """Pull running-configs over SSH with netmiko (optional extra).

    Credentials come from NCC_USERNAME / NCC_PASSWORD / NCC_ENABLE_SECRET, or are prompted for.
    """
    try:
        hosts = load_inventory(_read_text(inventory))
    except FetchError as exc:
        raise _error(str(exc)) from exc
    username = os.environ.get("NCC_USERNAME") or typer.prompt("SSH username")
    password = os.environ.get("NCC_PASSWORD") or typer.prompt("SSH password", hide_input=True)
    secret = os.environ.get("NCC_ENABLE_SECRET") or None
    try:
        results = fetch_all(hosts, out, username, password, secret)
    except FetchError as exc:
        raise _error(str(exc)) from exc
    failed = 0
    for r in results:
        if r.ok:
            typer.echo(f"ok    {r.name} -> {r.path}")
        else:
            failed += 1
            typer.echo(f"FAIL  {r.name}: {r.error}")
    if failed:
        raise typer.Exit(EXIT_FAIL if failed < len(results) else EXIT_ERROR)
