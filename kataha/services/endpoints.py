"""Recover the API surface a front end talks to, from its own source map.

A minified bundle does not name its routes; the source it was built from does.
my.account.posti.fi shipped 53 application paths in its map, and three of them
answered with a 405 that proved they exist. That is the only route discovery this
project has found that produces live endpoints rather than guesses.

Two filters matter. Vendor code contributes thousands of paths that belong to
libraries, and asset paths are not API paths. Both are removed before anything is
probed, because the point is a short list worth one request each.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# The three characters a JavaScript string can be quoted with. Built from code
# points because a literal mixing them is unreadable and unmaintainable.
_QUOTES = chr(34) + chr(39) + chr(96)
_PATH = re.compile(
    "[" + re.escape(_QUOTES) + "]"
    "([/][A-Za-z0-9._~/{}$:-]{2,70})"
    "[" + re.escape(_QUOTES) + "]"
)

# Prefixes that identify a file rather than an endpoint.
_ASSET = re.compile(r"^/(?:assets?|static|img|images|css|fonts?|media|webpack)/", re.I)

# Segments too generic to be worth a request on their own.
_GENERIC = frozenset({"", "/api", "/v1", "/v2", "/v3", "/rest", "/graphql"})


@dataclass(frozen=True)
class Endpoint:
    path: str
    from_vendor: bool


def extract(sources: list[str], contents: list[str], limit: int = 200) -> list[Endpoint]:
    """Application paths a map names, vendor paths flagged rather than dropped."""
    seen: dict[str, bool] = {}
    for index, body in enumerate(contents):
        if not isinstance(body, str):
            continue
        source = sources[index] if index < len(sources) else ""
        vendor = "node_modules" in source
        for match in _PATH.finditer(body):
            path = match.group(1)
            if _ASSET.match(path):
                continue
            if path in _GENERIC:
                continue
            # A path seen in application code stays an application path even when a
            # vendored copy also names it.
            seen[path] = seen.get(path, True) and vendor
    out = [Endpoint(path=p, from_vendor=v) for p, v in seen.items()]
    out.sort(key=lambda e: (e.from_vendor, e.path))
    return out[:limit]


def summarise(endpoints: list[Endpoint]) -> dict:
    app = [e for e in endpoints if not e.from_vendor]
    api = [e for e in app if e.path.startswith("/api/")]
    return {
        "paths": len(endpoints),
        "in_app": len(app),
        "in_vendor": len(endpoints) - len(app),
        "api_prefixed": len(api),
    }
