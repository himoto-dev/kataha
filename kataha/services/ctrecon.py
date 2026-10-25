"""Find hosts inside a programme's scope that the scope list does not name.

Certificate transparency lists every name that ever appeared in a certificate for a
domain, which is usually more than the programme wrote down. Those extra names are
worth looking at because a host nobody remembered to list is the one least likely to
have been hardened -- and the scope gate decides which of them may be touched.

Three things matter here and only the first is the lookup:

1. a wildcard entry is what authorises discovery at all
2. every discovered name goes through the scope gate before it is recorded
3. a name the gate refuses is counted, not dropped, so the reader can see the gate
   was doing something
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kataha.core.errors import AdapterError
from kataha.core.policy import Scope


def apex_of(identifier: str) -> str:
    """The registrable name to ask CT about, from a wildcard scope entry.

    Programmes write wildcards several ways -- "*.example.com", "example.com*",
    "*.example.com,example.net" -- and an apex taken verbatim from the entry asked
    crt.sh about a string ending in a star, which returns nothing at all. A silent
    empty result then reads as "the programme has no subdomains", which is the same
    absence-as-fact mistake in a new place.
    """
    text = (identifier or "").strip().lower()
    if not text:
        return ""
    text = text.split(",")[0].strip()
    if text.startswith("*."):
        text = text[2:]
    text = text.rstrip("*").strip().strip(".")
    if "://" in text:
        from urllib.parse import urlsplit

        text = urlsplit(text).hostname or ""
    text = text.split("/")[0].split(":")[0]
    if text.count(".") < 1:
        return ""
    return text


@dataclass
class Discovery:
    apex: str
    names: list[str] = field(default_factory=list)
    in_scope: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    already_listed: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def new(self) -> list[str]:
        return [n for n in self.in_scope if n not in self.already_listed]


def discover(apex: str, scope: Scope, listed: set[str], adapter, limit: int = 500) -> Discovery:
    """Query CT for a wildcard apex and keep what the scope allows."""
    result = Discovery(apex=apex)
    try:
        rows = adapter.lookup(apex)
    except AdapterError as exc:
        result.error = str(exc)[:120]
        return result

    seen: set[str] = set()
    for row in rows:
        for key in ("name_value", "common_name"):
            for raw in str(row.get(key) or "").splitlines():
                host = raw.strip().lower().lstrip("*.").rstrip(".")
                if not host or host in seen:
                    continue
                seen.add(host)
                result.names.append(host)
                if len(result.names) >= limit:
                    break
            if len(result.names) >= limit:
                break
        if len(result.names) >= limit:
            break

    for host in result.names:
        if host in listed:
            result.already_listed.append(host)
            continue
        decision = scope.allows(host)
        if decision.allowed:
            result.in_scope.append(host)
        else:
            result.refused.append(host)
    return result


def summarise(discoveries: list[Discovery]) -> dict:
    return {
        "apexes": len(discoveries),
        "names": sum(len(d.names) for d in discoveries),
        "in_scope": sum(len(d.in_scope) for d in discoveries),
        "new": sum(len(d["new"] if isinstance(d, dict) else d.new) for d in discoveries),
        "refused": sum(len(d.refused) for d in discoveries),
        "already_listed": sum(len(d.already_listed) for d in discoveries),
        "errors": [d.error for d in discoveries if d.error],
    }
