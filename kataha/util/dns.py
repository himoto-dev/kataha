"""DNS lookups with the standard library only.

gethostbyname_ex returns (canonical name, aliases, addresses), and the canonical
name is the CNAME target when it differs from the query. That is enough for the
takeover question, which is "does this host point at a provider that would serve
an unclaimed resource", and it avoids pulling a dependency in for it.

A resolver that can answer when the chain is broken would need a real DNS client.
That gap is stated rather than papered over: a failing host here is recorded as
not-resolving, with no guess about where it used to point.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field


@dataclass
class DnsAnswer:
    host: str
    canonical: str = ""
    aliases: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def resolves(self) -> bool:
        return not self.error and bool(self.addresses)

    @property
    def cname(self) -> str:
        """The CNAME target, empty when the host is not an alias."""
        host = self.host.lower().rstrip(".")
        canon = self.canonical.lower().rstrip(".")
        if canon and canon != host:
            return canon
        return ""


def lookup(host: str) -> DnsAnswer:
    try:
        canonical, aliases, addresses = socket.gethostbyname_ex(host)
        return DnsAnswer(
            host=host,
            canonical=canonical or "",
            aliases=list(aliases or []),
            addresses=list(addresses or []),
        )
    except socket.gaierror as exc:
        return DnsAnswer(host=host, error=f"gaierror: {exc}")
    except OSError as exc:
        return DnsAnswer(host=host, error=f"oserror: {exc}")
