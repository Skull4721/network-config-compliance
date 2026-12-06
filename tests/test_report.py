from __future__ import annotations

import csv
import io
import json

from netcompliance.drift import compare_text
from netcompliance.engine import audit_fleet
from netcompliance.report import CSV_FIELDS, drift_to_html, score_band, to_csv, to_html, to_json, to_text

from .conftest import device

BAD = """
hostname bad-sw
enable password 7 0822455D0A16
snmp-server community public RO
interface Gi1/0/1
 description [user] "Lobby" <kiosk> & co
 switchport mode access
line vty 0 4
 transport input telnet
"""
GOOD = """
! ncc-waive: NCC-RTR-001 lab router, source routing irrelevant
hostname good-rtr
ip ssh version 2
"""


def fleet(baseline):
    return audit_fleet([device(BAD, "bad.cfg"), device(GOOD, "good.cfg")], baseline)


def test_json_structure(baseline) -> None:
    data = json.loads(to_json(fleet(baseline), generated_at="2026-01-01 00:00 UTC"))
    assert data["generated_at"] == "2026-01-01 00:00 UTC"
    assert data["fleet"]["devices"] == 2
    assert data["fleet"]["worst_severity"] == "critical"
    bad = data["devices"][0]
    assert bad["name"] == "bad-sw" and bad["device_type"] == "switch"
    vty = next(r for r in bad["results"] if r["rule_id"] == "NCC-MGMT-001")
    assert vty["status"] == "fail"
    assert vty["findings"][0]["remediation"] == ["line vty 0 4", " transport input ssh", " exit"]
    assert bad["fix_script"]
    good = data["devices"][1]
    waived = next(r for r in good["results"] if r["rule_id"] == "NCC-RTR-001")
    assert waived["status"] == "waived" and "lab router" in waived["waiver_reason"]
    assert "0822455D0A16" not in json.dumps(data)


def test_csv_rows(baseline) -> None:
    rows = list(csv.DictReader(io.StringIO(to_csv(fleet(baseline)))))
    assert rows and list(rows[0]) == CSV_FIELDS
    assert {r["status"] for r in rows} == {"fail", "waived"}
    snmp = next(r for r in rows if r["rule_id"] == "NCC-SNMP-001")
    assert snmp["device"] == "bad-sw" and snmp["severity"] == "critical"
    assert "no snmp-server community public" in snmp["remediation"]


def test_html_report_escapes_and_contains_sections(baseline) -> None:
    html = to_html(fleet(baseline), generated_at="2026-01-01 00:00 UTC")
    assert html.startswith("<!DOCTYPE html>")
    assert "Fleet score" in html and "bad-sw" in html and "good-rtr" in html
    assert 'id="dev-bad-sw"' in html
    assert "NCC-SNMP-001" in html and "no snmp-server community public" in html
    assert "Full fix script for bad-sw" in html
    assert "lab router, source routing irrelevant" in html
    # User text in descriptions never reaches the page unescaped.
    assert "<kiosk>" not in html
    assert "0822455D0A16" not in html


def test_html_clean_device(baseline) -> None:
    from pathlib import Path

    text = (Path(__file__).parent.parent / "samples/fixed/access-sw-01.cfg").read_text()
    html = to_html(audit_fleet([device(text)], baseline))
    assert "All applicable rules pass." in html
    assert "Most common failures" not in html


def test_text_summary(baseline) -> None:
    text = to_text(fleet(baseline), verbose=True)
    assert "bad-sw" in text and "FLEET" in text
    assert "[CRITICAL] NCC-SNMP-001" in text


def test_score_band() -> None:
    assert [score_band(s) for s in (95, 75, 10)] == ["good", "fair", "poor"]


def test_drift_html() -> None:
    report = compare_text("hostname a\n", "hostname b\n<script>\n", left="a.cfg", right="b.cfg")
    html = drift_to_html(report, generated_at="now")
    assert "Config drift: b.cfg" in html
    assert "- hostname a" in html and "+ hostname b" in html
    assert "<script>" not in html
    clean = drift_to_html(compare_text("hostname a\n", "hostname a\n"))
    assert "No drift" in clean
