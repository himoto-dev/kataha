"""Turn certificate-transparency output into a scoped host list.

Certificate transparency is passive: the logs are a public record of certificates
that were issued, and reading them involves no request to the target at all. That
makes it the right first step for a wildcard scope, where the interesting hostnames
are ones the programme never listed individually.

The filtering here is deliberately strict. A CT query returns every name on a
certificate, including names belonging to other people, and a scanner that follows
those is scanning outside the scope it was given.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass
class EnumResult:
    apex: str
    seen: int = 0
    in_scope: list[str] = field(default_factory=list)
    dropped_out_of_scope: int = 0
    dropped_wildcard: int = 0
    dropped_invalid: int = 0


def _valid_host(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if not host or len(host) > 253 or "." not in host:
        return False
    return all(_LABEL.match(label) for label in host.split("."))


def names_from_crtsh(payload: list[dict]) -> set[str]:
    """Every distinct DNS name mentioned in a crt.sh JSON response."""
    out: set[str] = set()
    for entry in payload or []:
        for field_name in ("name_value", "common_name"):
            raw = entry.get(field_name) or ""
            for line in str(raw).splitlines():
                out.add(line.strip().lower())
    return {n for n in out if n}


def collect(apex: str, payload: list[dict]) -> EnumResult:
    """Keep only names that are the apex itself or one label under it.

    A wildcard scope covers *.apex. It does not cover a different registrable
    domain that happened to share a certificate, and it does not cover the apex
    itself unless the programme said so.
    """
    apex = apex.strip().lower().rstrip(".")
    result = EnumResult(apex=apex)
    for name in names_from_crtsh(payload):
        result.seen += 1
        if name.startswith("*."):
            result.dropped_wildcard += 1
            continue
        if not _valid_host(name):
            result.dropped_invalid += 1
            continue
        if name == apex:
            result.in_scope.append(name)
            continue
        if not name.endswith("." + apex):
            result.dropped_out_of_scope += 1
            continue
        # Only one label under the apex: a.b.apex is not covered by *.apex.
        if name[: -(len(apex) + 1)].count(".") != 0:
            result.dropped_out_of_scope += 1
            continue
        result.in_scope.append(name)
    result.in_scope = sorted(set(result.in_scope))
    return result
