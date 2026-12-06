"""Optional: pull running-configs over SSH with netmiko.

netmiko is an optional dependency (``pip install .[fetch]``). Everything else in
this tool works on saved config files, so the audit can run in CI with no
network access. The connection factory is injectable, which is how the tests
exercise this module without a device or netmiko installed.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ConnectFactory = Callable[..., Any]
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class FetchError(RuntimeError):
    """Raised for inventory problems or when netmiko is not installed."""


@dataclass(frozen=True)
class InventoryHost:
    name: str
    host: str
    device_type: str = "cisco_ios"
    port: int = 22


@dataclass(frozen=True)
class FetchResult:
    name: str
    path: Path | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def load_inventory(text: str) -> list[InventoryHost]:
    """Parse an inventory file: ``hosts: [{name, host, device_type?, port?}]``."""
    data = yaml.safe_load(text) or {}
    hosts = data.get("hosts") if isinstance(data, dict) else None
    if not isinstance(hosts, list) or not hosts:
        raise FetchError("inventory must have a non-empty 'hosts' list")
    out: list[InventoryHost] = []
    for i, item in enumerate(hosts, 1):
        if not isinstance(item, dict) or "host" not in item:
            raise FetchError(f"inventory entry {i} needs at least 'host'")
        out.append(
            InventoryHost(
                name=str(item.get("name") or item["host"]),
                host=str(item["host"]),
                device_type=str(item.get("device_type", "cisco_ios")),
                port=int(item.get("port", 22)),
            )
        )
    return out


def _netmiko_connect() -> ConnectFactory:
    try:
        from netmiko import ConnectHandler  # type: ignore[import-not-found]
    except ImportError as exc:
        raise FetchError("netmiko is not installed; run: pip install '.[fetch]'") from exc
    return ConnectHandler


def fetch_config(
    host: InventoryHost,
    username: str,
    password: str,
    enable_secret: str | None = None,
    connect: ConnectFactory | None = None,
    timeout: int = 30,
) -> str:
    factory = connect or _netmiko_connect()
    params: dict[str, Any] = {
        "device_type": host.device_type,
        "host": host.host,
        "port": host.port,
        "username": username,
        "password": password,
        "timeout": timeout,
    }
    if enable_secret:
        params["secret"] = enable_secret
    conn = factory(**params)
    try:
        if enable_secret:
            conn.enable()
        output = conn.send_command("show running-config")
    finally:
        conn.disconnect()
    if not isinstance(output, str) or ("hostname" not in output and "interface" not in output):
        raise FetchError(f"{host.name}: output does not look like a running-config")
    return output


def safe_filename(name: str) -> str:
    cleaned = _SAFE_NAME.sub("_", name).strip("._")
    return (cleaned or "device") + ".cfg"


def fetch_all(
    hosts: list[InventoryHost],
    out_dir: Path,
    username: str,
    password: str,
    enable_secret: str | None = None,
    connect: ConnectFactory | None = None,
) -> list[FetchResult]:
    """Fetch every host; one failure does not stop the others."""
    out_dir.mkdir(parents=True, exist_ok=True)
    factory = connect or _netmiko_connect()
    results: list[FetchResult] = []
    for host in hosts:
        try:
            text = fetch_config(host, username, password, enable_secret, connect=factory)
        except Exception as exc:  # noqa: BLE001 - report per-host errors and keep going
            results.append(FetchResult(host.name, None, f"{type(exc).__name__}: {exc}"))
            continue
        path = out_dir / safe_filename(host.name)
        path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        results.append(FetchResult(host.name, path))
    return results
