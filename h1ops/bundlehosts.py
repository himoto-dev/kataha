"""Harvest hostnames referenced from JavaScript bundles.

Certificate transparency only reveals hosts that already hold a public
certificate. Bundles frequently reference internal or pre-production hostnames
that never appear in CT logs, so they are a different discovery surface.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
OUT = Path("runs/global/bundle-hosts.json")

SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
# Absolute URLs and bare hostnames inside string literals.
HOST_RE = re.compile(r'(?:https?|wss?)://([a-z0-9](?:[a-z0-9\-.]{1,120})[a-z0-9])(?::\d+)?', re.I)
BARE_RE = re.compile(r'["\']([a-z0-9](?:[a-z0-9\-]{0,60})\.){2,}[a-z]{2,24}["\']')

# Hostnames that look like internal or non-production infrastructure.
INTERESTING = re.compile(
    r"(^|[-.])(internal|intranet|int|corp|admin|backend|backoffice|private|"
    r"dev|qa|uat|test|staging|stage|sandbox|preprod|hotfix|local)([-.]|$)",
    re.I,
)

SKIP_SUFFIX = (
    "w3.org", "schema.org", "googleapis.com", "gstatic.com", "cloudflare.com",
    "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "bootstrapcdn.com",
    "google-analytics.com", "googletagmanager.com", "facebook.net",
    "sentry.io", "newrelic.com", "example.com", "localhost",
)


@dataclass
class BundleHosts:
    handle: str
    host: str
    bundles: int = 0
    hosts: list[str] = field(default_factory=list)
    interesting: list[str] = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "host": self.host,
            "bundles": self.bundles,
            "interesting": sorted(set(self.interesting)),
            "hosts": sorted(set(self.hosts))[:80],
            "error": self.error,
        }


def _fetch(url: str, *, limit: int = 3_000_000, timeout: float = 20.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(limit).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""


def _is_own(host: str, apex: str) -> bool:
    h = host.lower()
    a = apex.lower()
    return h == a or h.endswith("." + a)


def harvest(handle: str, host: str, apex: str, *, max_scripts: int = 12) -> BundleHosts:
    out = BundleHosts(handle=handle, host=host)
    html = _fetch("https://" + host + "/")
    if not html:
        out.error = "home fetch failed"
        return out

    srcs = SCRIPT_RE.findall(html)[:max_scripts]
    blob = ""
    for src in srcs:
        url = urllib.parse.urljoin("https://" + host + "/", src)
        if not url.startswith("http"):
            continue
        body = _fetch(url)
        if body:
            out.bundles += 1
            blob += body

    if not blob:
        out.error = "no bundle text"
        return out

    found: set[str] = set()
    for m in HOST_RE.finditer(blob):
        found.add(m.group(1).lower())
    for m in BARE_RE.finditer(blob):
        found.add(m.group(1).lower())

    for h in found:
        if any(h == s or h.endswith("." + s) for s in SKIP_SUFFIX):
            continue
        if not _is_own(h, apex):
            continue
        out.hosts.append(h)
        if INTERESTING.search(h) and h != host:
            out.interesting.append(h)

    return out


def load_done() -> dict:
    try:
        return json.loads(OUT.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def save(done: dict) -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(done, indent=1, ensure_ascii=False), encoding="utf-8")
