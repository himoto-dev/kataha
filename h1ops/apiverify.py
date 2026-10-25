"""Active API endpoint verification.

The passive scanner can only see strings inside HTML/JS. This module confirms
which of those paths actually answer with JSON on the host's own origin, and
drops third-party SaaS, CDN and SPA-fallback noise.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Hosts that are never the program's own asset.
THIRD_PARTY = (
    "googleapis.com", "gstatic.com", "cloudflare.com", "cloudfront.net",
    "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "bootstrapcdn.com",
    "doubleclick.net", "googletagmanager.com", "google-analytics.com",
    "facebook.net", "twitter.com", "hotjar.com", "segment.io", "segment.com",
    "sentry.io", "newrelic.com", "datadoghq.com", "atlassian.net",
    "hs-scripts.com", "hubspot.com", "hsforms.net", "marketo.com",
    "zendesk.com", "zopim.com", "intercom.io", "intercomcdn.com",
    "statuspage.io", "helpscout.net", "freshdesk.com", "salesforce-sites.com",
    "force.com", "my.salesforce.com", "pardot.com", "eloqua.com",
    "salesforce.com", "sfmc-content.com", "sfmc-marketing.com",
    "akamaihd.net", "akamai.net", "amazon-adsystem.com", "rubiconproject.com",
    "criteo.com", "taboola.com", "outbrain.com", "youtube.com", "ytimg.com",
    "vimeo.com", "wistia.com", "typekit.net", "fontawesome.com",
)

SPA_MARKERS = (
    "<!doctype html", "<html", "you need to enable javascript",
    "window.__", "__next_data__", "app-root", "root div",
)


@dataclass
class ApiProbe:
    handle: str
    host: str
    path: str
    status: int = 0
    ctype: str = ""
    body_head: str = ""
    verdict: str = "unknown"
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "host": self.host,
            "path": self.path,
            "status": self.status,
            "ctype": self.ctype,
            "verdict": self.verdict,
            "note": self.note,
            "body_head": self.body_head[:200],
        }


def is_third_party(host: str) -> bool:
    h = host.lower()
    return any(h == t or h.endswith("." + t) for t in THIRD_PARTY)


def is_spa_fallback(body: str, ctype: str) -> bool:
    """A generic '<html' is not enough: every HTML page has one.

    Only treat the response as a client-side shell when it carries a marker
    that is specific to a JS framework bootstrapping an empty document.
    """
    if "text/html" not in ctype:
        return False
    low = body[:4000].lower()
    strong = (
        "you need to enable javascript",
        "window.__next_data__",
        "window.__nuxt__",
        "window.__initial_state__",
        "<app-root",
        "id=\"root\"></div>",
        "id=\"__next\"",
        "noscript>you need to",
    )
    if any(m in low for m in strong):
        return True
    # An empty shell: html that renders essentially nothing. A page with real
    # prose is not a fallback even if it is short.
    import re as _re

    text = _re.sub(r"<script.*?</script>", " ", low, flags=_re.S)
    text = _re.sub(r"<style.*?</style>", " ", text, flags=_re.S)
    text = _re.sub(r"<[^>]+>", " ", text)
    visible = " ".join(text.split())
    # A shell renders nothing: allow at most a single word of body text.
    # Two or more words means the server returned real prose.
    words = visible.split()
    return len(words) <= 1


def probe_api(handle: str, host: str, path: str, *, timeout: float = 12.0) -> ApiProbe:
    p = ApiProbe(handle=handle, host=host, path=path)
    if is_third_party(host):
        p.verdict = "third-party"
        return p

    url = "https://" + host.rstrip("/") + path
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "application/json, text/plain, */*")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(20000).decode("utf-8", "replace")
            p.status = r.status
            p.ctype = (r.headers.get("content-type") or "").lower()
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(20000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        p.status = exc.code
        p.ctype = ((exc.headers or {}).get("content-type") or "").lower()
    except Exception as exc:  # noqa: BLE001
        p.verdict = "error"
        p.note = str(exc)[:120]
        return p

    p.body_head = body[:400]
    if p.status != 200:
        p.verdict = "not-200"
        return p

    if is_spa_fallback(body, p.ctype):
        p.verdict = "spa-fallback"
        return p

    if "json" in p.ctype:
        p.verdict = "json"
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                p.note = "keys=" + ",".join(list(parsed.keys())[:8])
            elif isinstance(parsed, list):
                p.note = "array[%d]" % len(parsed)
        except json.JSONDecodeError:
            p.note = "unparseable json"
        return p

    p.verdict = "other"
    return p


def verify_paths(handle: str, host: str, paths: list[str], *, delay: float = 0.4) -> list[ApiProbe]:
    out: list[ApiProbe] = []
    for path in paths[:40]:
        out.append(probe_api(handle, host, path))
        time.sleep(delay)
    return out


def load_api_flags(path: str = "runs/global/flags.jsonl") -> list[dict]:
    rows = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                if row.get("reason") == "api-paths":
                    rows.append(row)
    except FileNotFoundError:
        pass
    return rows
