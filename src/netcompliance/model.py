"""Device and interface model built on top of the parsed config tree."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .parser import Block, ParsedConfig, parse_config

# Interface types that are not physical ports. L2 port rules skip these.
_VIRTUAL_PREFIXES = ("loopback", "vlan", "tunnel", "null", "nvi", "bdi", "virtual-", "dialer")
_TAG = re.compile(r"\[([A-Za-z0-9_:, \-]+)\]")
_UNUSED_WORDS = re.compile(r"\b(unused|spare|not in use)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Interface:
    name: str
    block: Block
    description: str
    mode: str  # "access", "trunk", "routed" or "none"
    shutdown: bool
    physical: bool
    roles: frozenset[str]

    def lines(self) -> list[str]:
        return self.block.child_texts()


@dataclass
class Device:
    name: str
    source: str
    config: ParsedConfig
    device_type: str
    interfaces: list[Interface]
    waivers: dict[str, str] = field(default_factory=dict)

    def global_lines(self) -> list[str]:
        return self.config.global_lines()


def description_tags(description: str) -> set[str]:
    """Role tags from an interface description.

    ``description [user] Floor 2 desk 14`` -> ``{"user"}``;
    ``description [edge, isp] Uplink to ISP`` -> ``{"edge", "isp"}``;
    ``[role:uplink]`` is accepted too.
    """
    tags: set[str] = set()
    for group in _TAG.findall(description):
        for raw in group.split(","):
            tag = raw.strip().lower()
            if tag.startswith("role:"):
                tag = tag[5:].strip()
            if tag:
                tags.add(tag)
    return tags


def build_interface(block: Block) -> Interface:
    name = block.text.split(None, 1)[1].strip()
    children = block.child_texts()
    description = ""
    for line in children:
        if line.startswith("description "):
            description = line[len("description ") :].strip()
            break
    if any(line == "switchport mode access" for line in children):
        mode = "access"
    elif any(line == "switchport mode trunk" for line in children):
        mode = "trunk"
    elif any(line.startswith("ip address ") or line.startswith("ipv6 address ") for line in children):
        mode = "routed"
    else:
        mode = "none"
    shutdown = "shutdown" in children
    physical = not name.lower().startswith(_VIRTUAL_PREFIXES)
    roles = description_tags(description)
    roles.add(mode)
    if _UNUSED_WORDS.search(description):
        roles.add("unused")
    return Interface(
        name=name,
        block=block,
        description=description,
        mode=mode,
        shutdown=shutdown,
        physical=physical,
        roles=frozenset(roles),
    )


def infer_device_type(config: ParsedConfig, interfaces: list[Interface]) -> str:
    override = config.directives.get("device-type")
    if override:
        return override[-1].strip().lower()
    if any(i.mode in ("access", "trunk") for i in interfaces):
        return "switch"
    if any(line.startswith("spanning-tree mode") for line in config.global_lines()):
        return "switch"
    return "router"


def parse_waivers(config: ParsedConfig) -> dict[str, str]:
    """``! ncc-waive: NCC-SNMP-002 reason text`` -> ``{"NCC-SNMP-002": "reason text"}``."""
    waivers: dict[str, str] = {}
    for value in config.directives.get("waive", []):
        parts = value.split(None, 1)
        if parts:
            waivers[parts[0].upper()] = parts[1].strip() if len(parts) > 1 else "no reason given"
    return waivers


def build_device(text: str, source: str = "<memory>") -> Device:
    config = parse_config(text)
    interfaces = [build_interface(b) for b in config.find(r"^interface \S")]
    name = config.hostname() or Path(source).stem
    return Device(
        name=name,
        source=source,
        config=config,
        device_type=infer_device_type(config, interfaces),
        interfaces=interfaces,
        waivers=parse_waivers(config),
    )


def load_device(path: Path) -> Device:
    return build_device(path.read_text(encoding="utf-8", errors="replace"), source=path.name)


CONFIG_SUFFIXES = (".cfg", ".conf", ".txt", ".ios")


def discover_configs(target: Path) -> list[Path]:
    """A single file, or every config-looking file in a folder (non-recursive, sorted)."""
    if target.is_file():
        return [target]
    if not target.is_dir():
        raise FileNotFoundError(f"no such file or folder: {target}")
    return sorted(p for p in target.iterdir() if p.is_file() and p.suffix.lower() in CONFIG_SUFFIXES)
