"""Parse Cisco IOS-style running-configs into a section hierarchy.

The parser is deliberately small and dependency-free. It understands:

* indentation-based nesting (global -> interface -> child, any depth)
* ``!`` separator and comment lines (ignored, but ``! ncc-...`` directives are kept)
* multi-line banners with arbitrary delimiters (``^C``, ``#``, ``%`` ...)
* ``interface range`` statements, which are expanded to one block per interface
* ``show running-config`` preamble lines (``Building configuration...`` etc.)
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

_PREAMBLE = re.compile(
    r"^(Building configuration\.\.\.|Current configuration\s*:.*|"
    r"Last configuration change.*|NVRAM config last updated.*)$"
)
_BANNER = re.compile(r"^banner\s+(\S+)\s*(.*)$")
_DIRECTIVE = re.compile(r"^!\s*ncc-([a-z-]+)\s*:?\s*(.*)$", re.IGNORECASE)
_RANGE_ITEM = re.compile(r"^\s*([A-Za-z-]+)\s*(\d+(?:/\d+)*/)?(\d+)\s*(?:-\s*(\d+))?\s*$")


class ConfigParseError(ValueError):
    """Raised when a config cannot be parsed (for example an unterminated banner)."""


@dataclass
class Block:
    """One configuration line and the lines nested under it."""

    text: str
    line_no: int
    children: list[Block] = field(default_factory=list)
    banner_text: str | None = None

    def iter_lines(self, depth: int = 0) -> Iterator[tuple[int, Block]]:
        yield depth, self
        for child in self.children:
            yield from child.iter_lines(depth + 1)

    def child_texts(self) -> list[str]:
        """Direct child lines, stripped."""
        return [c.text for c in self.children]

    def descendant_texts(self) -> list[str]:
        """All lines below this block, at any depth."""
        return [b.text for d, b in self.iter_lines() if d > 0]

    def find_children(self, pattern: str | re.Pattern[str]) -> list[Block]:
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        return [c for c in self.children if rx.search(c.text)]

    def render(self, indent: int = 0) -> str:
        """Render the block back to IOS text."""
        pad = " " * indent
        if self.banner_text is not None:
            return f"{pad}{self.text} ^C\n{self.banner_text}\n^C"
        lines = [pad + self.text]
        lines.extend(child.render(indent + 1) for child in self.children)
        return "\n".join(lines)


@dataclass
class ParsedConfig:
    """A parsed configuration: top-level blocks plus ``! ncc-`` directives."""

    blocks: list[Block]
    directives: dict[str, list[str]] = field(default_factory=dict)

    def find(self, pattern: str | re.Pattern[str]) -> list[Block]:
        """Top-level blocks whose text matches ``pattern`` (regex search)."""
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        return [b for b in self.blocks if rx.search(b.text)]

    def global_lines(self) -> list[str]:
        return [b.text for b in self.blocks]

    def hostname(self) -> str | None:
        for b in self.blocks:
            if b.text.startswith("hostname "):
                return b.text.split(None, 1)[1].strip()
        return None

    def render(self) -> str:
        return "\n".join(b.render() for b in self.blocks) + "\n"


def _indent_of(raw: str) -> int:
    expanded = raw.expandtabs(4)
    return len(expanded) - len(expanded.lstrip(" "))


def _banner_delimiter(rest: str) -> tuple[str, str]:
    """Return (delimiter, text after the delimiter on the same line)."""
    if rest.startswith("^C"):
        return "^C", rest[2:]
    if rest.startswith("\x03"):
        return "\x03", rest[1:]
    if not rest:
        raise ConfigParseError("banner without delimiter")
    return rest[0], rest[1:]


def expand_interface_range(spec: str) -> list[str]:
    """Expand an ``interface range`` argument into interface names.

    >>> expand_interface_range("GigabitEthernet1/0/1 - 3 , Gi1/0/10")
    ['GigabitEthernet1/0/1', 'GigabitEthernet1/0/2', 'GigabitEthernet1/0/3', 'Gi1/0/10']
    """
    names: list[str] = []
    last_type = ""
    for part in spec.split(","):
        if not part.strip():
            continue
        match = _RANGE_ITEM.match(part)
        if not match:
            # Allow "1/0/5" shorthand that reuses the previous interface type.
            short = re.match(r"^\s*(\d+(?:/\d+)*/)?(\d+)\s*(?:-\s*(\d+))?\s*$", part)
            if not short or not last_type:
                raise ConfigParseError(f"cannot parse interface range item: {part.strip()!r}")
            itype, prefix, start, end = last_type, short.group(1) or "", short.group(2), short.group(3)
        else:
            itype, prefix, start, end = match.group(1), match.group(2) or "", match.group(3), match.group(4)
        last_type = itype
        lo, hi = int(start), int(end) if end else int(start)
        if hi < lo:
            raise ConfigParseError(f"descending interface range: {part.strip()!r}")
        names.extend(f"{itype}{prefix}{n}" for n in range(lo, hi + 1))
    if not names:
        raise ConfigParseError("empty interface range")
    return names


def parse_config(text: str) -> ParsedConfig:
    """Parse IOS configuration text into a :class:`ParsedConfig`."""
    roots: list[Block] = []
    directives: dict[str, list[str]] = {}
    # Stack of (indent, block). A sentinel at -1 holds the root list.
    stack: list[tuple[int, Block | None]] = [(-1, None)]
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    i = 0
    while i < len(lines):
        raw = lines[i].rstrip()
        line_no = i + 1
        i += 1
        stripped = raw.strip()
        if not stripped or _PREAMBLE.match(stripped) or stripped == "end":
            continue
        if stripped.startswith("!"):
            directive = _DIRECTIVE.match(stripped)
            if directive:
                directives.setdefault(directive.group(1).lower(), []).append(directive.group(2).strip())
            continue

        indent = _indent_of(raw)
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]

        banner = _BANNER.match(stripped) if indent == 0 else None
        if banner and banner.group(1) not in ("slip-ppp",):
            delim, after = _banner_delimiter(banner.group(2))
            body: list[str] = []
            if delim in after:
                body.append(after.split(delim, 1)[0])
            else:
                if after:
                    body.append(after)
                while True:
                    if i >= len(lines):
                        raise ConfigParseError(f"unterminated banner starting on line {line_no}")
                    nxt = lines[i].rstrip("\n")
                    i += 1
                    if delim in nxt:
                        before = nxt.split(delim, 1)[0]
                        if before:
                            body.append(before)
                        break
                    body.append(nxt)
            block = Block(text=f"banner {banner.group(1)}", line_no=line_no, banner_text="\n".join(body))
            roots.append(block)
            stack = [(-1, None)]
            continue

        range_match = re.match(r"^interface range\s+(.+)$", stripped, re.IGNORECASE)
        if range_match and parent is None:
            names = expand_interface_range(range_match.group(1))
            group = [Block(text=f"interface {n}", line_no=line_no) for n in names]
            roots.extend(group)
            # Children of the range line are copied to every expanded interface.
            child_lines: list[tuple[int, str, int]] = []
            while i < len(lines):
                nraw = lines[i].rstrip()
                if nraw.strip() and not nraw.strip().startswith("!") and _indent_of(nraw) > indent:
                    child_lines.append((_indent_of(nraw), nraw.strip(), i + 1))
                    i += 1
                elif not nraw.strip():
                    i += 1
                else:
                    break
            for blk in group:
                blk.children = [Block(text=t, line_no=ln) for _, t, ln in child_lines]
            stack = [(-1, None)]
            continue

        block = Block(text=stripped, line_no=line_no)
        if parent is None:
            roots.append(block)
        else:
            parent.children.append(block)
        stack.append((indent, block))
    return ParsedConfig(blocks=roots, directives=directives)
