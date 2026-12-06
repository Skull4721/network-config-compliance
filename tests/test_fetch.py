"""The fetch module is tested with a fake netmiko connection; no device or netmiko install needed."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import ClassVar

import pytest

from netcompliance.fetch import FetchError, InventoryHost, fetch_all, fetch_config, load_inventory, safe_filename

RUNNING = "Building configuration...\nhostname r1\ninterface Gi0/0\n ip address dhcp\nend"


class FakeConnection:
    instances: ClassVar[list[FakeConnection]] = []

    def __init__(self, **params):
        self.params = params
        self.enabled = False
        self.disconnected = False
        self.commands: list[str] = []
        FakeConnection.instances.append(self)
        if params["host"] == "unreachable":
            raise TimeoutError("connection timed out")

    def enable(self):
        self.enabled = True

    def send_command(self, command: str) -> str:
        self.commands.append(command)
        if self.params["host"] == "garbage":
            return "% Invalid input detected"
        return RUNNING

    def disconnect(self):
        self.disconnected = True


@pytest.fixture(autouse=True)
def _reset():
    FakeConnection.instances.clear()


def test_load_inventory_defaults() -> None:
    hosts = load_inventory(
        "hosts:\n  - {host: 10.0.0.1}\n  - {name: sw1, host: sw1.lab, device_type: cisco_xe, port: 2222}\n"
    )
    assert hosts[0] == InventoryHost(name="10.0.0.1", host="10.0.0.1")
    assert hosts[1].device_type == "cisco_xe" and hosts[1].port == 2222


@pytest.mark.parametrize("text", ["", "hosts: []", "hosts: [{name: x}]", "- just a list"])
def test_load_inventory_rejects_bad_input(text: str) -> None:
    with pytest.raises(FetchError):
        load_inventory(text)


def test_fetch_config_with_enable_and_disconnect() -> None:
    text = fetch_config(InventoryHost("r1", "10.0.0.1"), "u", "p", enable_secret="s", connect=FakeConnection)
    assert "hostname r1" in text
    conn = FakeConnection.instances[0]
    assert conn.enabled and conn.disconnected
    assert conn.commands == ["show running-config"]
    assert conn.params["secret"] == "s" and conn.params["device_type"] == "cisco_ios"


def test_fetch_config_rejects_non_config_output_and_still_disconnects() -> None:
    with pytest.raises(FetchError, match="does not look like"):
        fetch_config(InventoryHost("g", "garbage"), "u", "p", connect=FakeConnection)
    assert FakeConnection.instances[0].disconnected
    assert not FakeConnection.instances[0].enabled


def test_fetch_all_continues_after_failures(tmp_path: Path) -> None:
    hosts = [InventoryHost("core/rtr 01", "10.0.0.1"), InventoryHost("down", "unreachable")]
    results = fetch_all(hosts, tmp_path / "out", "u", "p", connect=FakeConnection)
    assert results[0].ok and results[0].path == tmp_path / "out" / "core_rtr_01.cfg"
    assert results[0].path.read_text().endswith("end\n")
    assert not results[1].ok and "TimeoutError" in results[1].error


def test_missing_netmiko_gives_clear_error(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "netmiko", None)
    with pytest.raises(FetchError, match="netmiko is not installed"):
        fetch_all([InventoryHost("r", "h")], tmp_path, "u", "p")


@pytest.mark.parametrize(
    ("name", "expected"), [("r1", "r1.cfg"), ("../etc/passwd", "etc_passwd.cfg"), ("...", "device.cfg")]
)
def test_safe_filename(name: str, expected: str) -> None:
    assert safe_filename(name) == expected
