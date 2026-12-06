from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from netcompliance.cli import app, policy_failed

from .conftest import SAMPLES

runner = CliRunner()
CONFIGS = SAMPLES / "configs"
FIXED = SAMPLES / "fixed" / "access-sw-01.cfg"
GOLDEN = SAMPLES / "golden" / "access-switch.j2"
VARS = SAMPLES / "golden" / "vars" / "access-sw-01.yaml"


def run(*args: str):
    return runner.invoke(app, [str(a) for a in args])


def test_version() -> None:
    result = run("--version")
    assert result.exit_code == 0 and "network-config-compliance" in result.output


def test_audit_samples_fails_by_default_and_writes_reports(tmp_path: Path) -> None:
    result = run(
        "audit", CONFIGS, "--html", tmp_path / "r.html", "--json", tmp_path / "r.json", "--csv", tmp_path / "r.csv"
    )
    assert result.exit_code == 1
    assert "FLEET" in result.output
    assert (tmp_path / "r.html").read_text().startswith("<!DOCTYPE html>")
    assert json.loads((tmp_path / "r.json").read_text())["fleet"]["devices"] == 8
    assert (tmp_path / "r.csv").read_text().startswith("device,")


def test_audit_fixed_config_passes() -> None:
    result = run("audit", FIXED, "--min-score", "100")
    assert result.exit_code == 0, result.output
    assert "PASS: fleet score 100.0%" in result.output


@pytest.mark.parametrize(("fmt", "marker"), [("json", '"fleet"'), ("csv", "device,source,")])
def test_audit_stdout_formats(fmt: str, marker: str) -> None:
    result = run("audit", CONFIGS / "dc-sw-01.cfg", "--format", fmt, "--fail-on", "none")
    assert result.exit_code == 0
    assert marker in result.output


def test_fail_on_threshold_and_min_score() -> None:
    # dc-sw-01 only fails a low-severity rule.
    path = CONFIGS / "dc-sw-01.cfg"
    assert run("audit", path).exit_code == 0
    assert run("audit", path, "--fail-on", "low").exit_code == 1
    assert run("audit", path, "--min-score", "99.5").exit_code == 1


def test_policy_failed() -> None:
    counts = {"critical": 0, "high": 0, "medium": 2, "low": 0}
    assert not policy_failed(counts, 90, "high", 0)
    assert policy_failed(counts, 90, "medium", 0)
    assert not policy_failed(counts, 90, "none", 0)
    assert policy_failed(counts, 90, "none", 95)


def test_audit_input_errors(tmp_path: Path) -> None:
    assert run("audit", tmp_path / "nope").exit_code == 2
    empty = tmp_path / "empty"
    empty.mkdir()
    result = run("audit", empty)
    assert result.exit_code == 2 and "no config files" in result.output
    broken = tmp_path / "broken.cfg"
    broken.write_text("banner motd ^C\nnever closed\n")
    result = run("audit", broken)
    assert result.exit_code == 2 and "unterminated banner" in result.output
    bad_rules = tmp_path / "rules.yaml"
    bad_rules.write_text("- id: nope\n")
    result = run("audit", FIXED, "--rules", bad_rules)
    assert result.exit_code == 2 and "invalid rules" in result.output


def test_audit_with_custom_rules(tmp_path: Path) -> None:
    rules = tmp_path / "org.yaml"
    rules.write_text(
        "rules:\n  - id: ORG-001\n    title: Domain set\n    severity: low\n    description: d\n"
        "    remediation: ip domain name corp.example.net\n"
        "    check: {type: global_present, pattern: '^ip domain.name '}\n"
    )
    result = run("audit", FIXED, "--rules", rules, "--fail-on", "low")
    assert result.exit_code == 0, result.output


def test_drift_command(tmp_path: Path) -> None:
    result = run(
        "drift", CONFIGS / "access-sw-01.cfg", FIXED, "--html", tmp_path / "d.html", "--json", tmp_path / "d.json"
    )
    assert result.exit_code == 1
    assert "@@ line vty 0 4 [changed]" in result.output
    assert result.output.startswith("--- configs/access-sw-01.cfg\n+++ fixed/access-sw-01.cfg")
    assert "<redacted>" in result.output
    assert json.loads((tmp_path / "d.json").read_text())["has_drift"] is True
    assert "Config drift" in (tmp_path / "d.html").read_text()
    assert run("drift", FIXED, FIXED).exit_code == 0
    assert run("drift", CONFIGS / "access-sw-01.cfg", FIXED, "--exit-zero").exit_code == 0
    shown = run("drift", CONFIGS / "access-sw-01.cfg", FIXED, "--show-secrets")
    assert "13061E010803557878" in shown.output


def test_drift_parse_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.cfg"
    bad.write_text("banner motd ^C\n")
    assert run("drift", bad, FIXED).exit_code == 2
    assert run("drift", tmp_path / "missing.cfg", FIXED).exit_code == 2


def test_golden_command(tmp_path: Path) -> None:
    ok = run("golden", GOLDEN, FIXED, "--vars", VARS)
    assert ok.exit_code == 0, ok.output
    bad = run(
        "golden",
        GOLDEN,
        CONFIGS / "access-sw-01.cfg",
        "--vars",
        VARS,
        "--html",
        tmp_path / "g.html",
        "--json",
        tmp_path / "g.json",
    )
    assert bad.exit_code == 1
    assert "- transport input ssh" in bad.output
    assert "Golden config check" in (tmp_path / "g.html").read_text()
    assert json.loads((tmp_path / "g.json").read_text())["mode"] == "golden"


def test_golden_var_overrides_and_errors(tmp_path: Path) -> None:
    result = run("golden", GOLDEN, FIXED, "--vars", VARS, "--var", "hostname=other-sw")
    assert result.exit_code == 1 and "- hostname other-sw" in result.output
    assert run("golden", GOLDEN, FIXED).exit_code == 2  # variables missing
    assert run("golden", GOLDEN, FIXED, "--vars", VARS, "--var", "novalue").exit_code == 2
    bad_vars = tmp_path / "v.yaml"
    bad_vars.write_text("- a list\n")
    assert run("golden", GOLDEN, FIXED, "--vars", bad_vars).exit_code == 2


def test_rules_command_formats() -> None:
    table = run("rules")
    assert table.exit_code == 0 and "NCC-MGMT-001" in table.output and "rules" in table.output
    md = run("rules", "--format", "markdown")
    assert md.output.startswith("| Rule | Severity |")
    assert "switch ([user] ports)" in md.output
    data = json.loads(run("rules", "--format", "json").output)
    assert len(data) >= 15 and {"id", "remediation", "references"} <= set(data[0])


def test_rules_command_bad_file(tmp_path: Path) -> None:
    bad = tmp_path / "r.yaml"
    bad.write_text("{}")
    assert run("rules", "--rules", bad).exit_code == 2


def test_fetch_command_uses_env_credentials(tmp_path: Path, monkeypatch) -> None:
    from netcompliance import cli

    inv = tmp_path / "inv.yaml"
    inv.write_text("hosts:\n  - {name: r1, host: 192.0.2.1}\n  - {name: r2, host: 192.0.2.2}\n")
    seen = {}

    def fake_fetch_all(hosts, out, username, password, secret):
        from netcompliance.fetch import FetchResult

        seen.update(username=username, password=password, secret=secret)
        return [FetchResult("r1", out / "r1.cfg"), FetchResult("r2", None, "TimeoutError: no route")]

    monkeypatch.setattr(cli, "fetch_all", fake_fetch_all)
    monkeypatch.setenv("NCC_USERNAME", "auditor")
    monkeypatch.setenv("NCC_PASSWORD", "pw")
    monkeypatch.delenv("NCC_ENABLE_SECRET", raising=False)
    result = run("fetch", inv, "--out", tmp_path / "out")
    assert result.exit_code == 1
    assert "ok    r1" in result.output and "FAIL  r2" in result.output
    assert seen == {"username": "auditor", "password": "pw", "secret": None}


def test_fetch_command_errors(tmp_path: Path, monkeypatch) -> None:
    from netcompliance import cli
    from netcompliance.fetch import FetchError

    inv = tmp_path / "inv.yaml"
    inv.write_text("hosts: []\n")
    assert run("fetch", inv).exit_code == 2

    inv.write_text("hosts:\n  - {host: 192.0.2.1}\n")
    monkeypatch.setenv("NCC_USERNAME", "u")
    monkeypatch.setenv("NCC_PASSWORD", "p")

    def no_netmiko(*args, **kwargs):
        raise FetchError("netmiko is not installed")

    monkeypatch.setattr(cli, "fetch_all", no_netmiko)
    result = run("fetch", inv)
    assert result.exit_code == 2 and "netmiko is not installed" in result.output
