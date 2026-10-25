"""Server-software vulnerability axis.

Combines fingerprinting with CVE matching and records the result as a signal,
so the existing judge and evolution loop apply to it unchanged.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import urllib.parse
from dataclasses import dataclass, field

from .cve import match_fingerprint
from .fingerprint import fingerprint

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Paths whose error output often reveals more software than the home page.
DEEP_PATHS = ("/", "/nonexistent-h1ops-path-9f3a", "/?p=999999", "/index.php",
              "/robots.txt", "/sitemap.xml", "/.well-known/security.txt")


@dataclass
class SoftwareFinding:
    host: str
    url: str = ""
    product: str = ""
    version: str = ""
    cve_count: int = 0
    top_cve: dict = field(default_factory=dict)
    confidence: float = 0.0
    source: str = ""

    def as_dict(self) -> dict:
        return {"host": self.host, "url": self.url, "product": self.product,
                "version": self.version, "cve_count": self.cve_count,
                "top_cve": self.top_cve, "confidence": self.confidence,
                "source": self.source}


def _fetch(url: str, *, timeout: float = 20.0) -> tuple[int, dict, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(400_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body
    except Exception:  # noqa: BLE001
        return -1, {}, ""


def profile(host: str, *, delay: float = 0.4, deep: bool = True) -> tuple:
    """Fingerprint a host from several paths, then look every product up in NVD."""
    merged = None
    home_headers: dict = {}
    for path in (DEEP_PATHS if deep else ("/",)):
        url = "https://" + host + path
        status, headers, body = _fetch(url)
        if status == -1:
            time.sleep(delay)
            continue
        fp = fingerprint(host, headers, body, url=url)
        if merged is None:
            merged = fp
            home_headers = headers
        else:
            for p in fp.products:
                merged.add(p.name, p.version, p.source, p.confidence)
        time.sleep(delay)

    if merged is None:
        return None, []

    from .audit import CLIENT_SIDE

    matches = match_fingerprint(merged)
    out: list[SoftwareFinding] = []
    for m in matches:
        if not m.cves:
            continue
        # A bundled client-side library is not a server-side CVE surface and
        # almost never yields a reportable finding. Recording it buried the
        # server products that do matter, so it is filtered at the source.
        if m.product.lower() in CLIENT_SIDE:
            continue
        top = m.cves[0]
        src = ""
        for p in merged.versioned():
            if p.name.lower() == m.product.lower():
                src = p.source
                break
        out.append(SoftwareFinding(
            host=host, url="https://" + host + "/", product=m.product,
            version=m.version, cve_count=len(m.cves),
            top_cve=top.as_dict(), confidence=m.confidence(), source=src))

    out.sort(key=lambda f: -f.confidence)
    return merged, out


def scan_hosts(hosts: list[str], *, delay: float = 0.4) -> list[SoftwareFinding]:
    found: list[SoftwareFinding] = []
    for h in hosts:
        try:
            _, fps = profile(h, delay=delay)
        except Exception:  # noqa: BLE001
            continue
        found.extend(fps)
        time.sleep(delay)
    return found
