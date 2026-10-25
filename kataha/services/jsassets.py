"""Discover same-origin JavaScript a page ships.

A secret in a bundle is the same class of problem as a secret in the page, and
bundles are where they actually live. The restriction that matters is *same
origin*: a CDN script is not the target's code, is frequently not in scope, and
fetching it would be a request to a third party the programme never scoped.

Only URLs already referenced by the page are followed. Nothing is guessed, so the
set of requests stays derivable from what the target itself published.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

_SCRIPT_SRC = re.compile(
    r"<script[^>]+src\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))",
    re.I,
)
_MODULE_SRC = re.compile(r"import\s*\(\s*[\"']([^\"']+\.m?js)[\"']", re.I)


def same_origin(host_url: str, candidate: str) -> bool:
    a = urlsplit(host_url)
    b = urlsplit(candidate)
    return (a.scheme or "https") == (b.scheme or "https") and a.netloc == b.netloc


def script_urls(page_url: str, html: str, limit: int = 3) -> list[str]:
    """Absolute same-origin script URLs referenced by the page, in page order."""
    out: list[str] = []
    seen: set[str] = set()
    for rx in (_SCRIPT_SRC, _MODULE_SRC):
        for m in rx.finditer(html or ""):
            raw = next((g for g in m.groups() if g), "").strip()
            if not raw or raw.startswith(("data:", "blob:", "javascript:")):
                continue
            absolute = urljoin(page_url, raw)
            if absolute in seen:
                continue
            if not same_origin(page_url, absolute):
                continue
            # Skip obvious analytics and framework CDNs even when proxied under the
            # same host; they carry no application secrets and cost a request.
            low = absolute.lower()
            if any(token in low for token in ("gtag", "googletagmanager", "analytics", "hotjar")):
                continue
            seen.add(absolute)
            out.append(absolute)
            if len(out) >= limit:
                return out
    return out
