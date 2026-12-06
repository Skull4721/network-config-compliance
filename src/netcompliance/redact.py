"""Mask secrets (password hashes, keys, SNMP communities) before they reach a report."""

from __future__ import annotations

import re

MASK = "<redacted>"
_RULES = (
    re.compile(r"(\bmd5(?: \d)?) \S+"),
    re.compile(r"(\b(?:password|secret)(?: \d)?) \S+"),
    re.compile(r"(^\s*key(?: \d)?) \S+"),
    re.compile(r"(\bkey-string(?: \d)?) \S+"),
    re.compile(r"(\bpre-shared-key(?: (?:local|remote))?(?: \d)?) \S+"),
    re.compile(r"(\bisakmp key(?: \d)?) \S+"),
    re.compile(r"(^snmp-server community) (?!(?i:public|private)\b)\S+"),
    re.compile(r"(^snmp-server host \S+ (?:vrf \S+ )?(?:informs )?(?:version (?:1|2c) )?)(?!version\b)\S+"),
)


def redact(line: str) -> str:
    """Return ``line`` with secret values replaced by ``<redacted>``.

    Default communities ``public`` and ``private`` stay visible: a report that
    hides them would hide the finding itself.
    """
    for rx in _RULES:
        line = rx.sub(lambda m: f"{m.group(1).rstrip()} {MASK}", line, count=1)
    return line
