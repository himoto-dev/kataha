"""Audit every stored detection and classify why it is right or wrong.

A detection is only trustworthy when the thing it claims to have found was
actually demonstrated. This module re-checks each stored signal against the
live host and assigns a verdict, so precision becomes a measured number rather
than a feeling.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
AUDIT = Path("runs/global/audit.jsonl")

# Why a detection turned out to be wrong.
FALSE_POSITIVE_CLASSES = {
    "static-catchall": "every path returns the same body; nothing dynamic is served",
    "cache-layer": "response comes from a CDN or page cache, not the application",
    "waf-blocked": "the edge rejects the request before it reaches the application",
    "version-misread": "the version string was read from a bundled asset, not the product",
    "unreachable": "the host no longer answers, so nothing can be confirmed",
    "third-party": "the asset belongs to a vendor, not the program",
    "out-of-scope": "the asset is not covered by the program",
    "stale": "the host answered at scan time but the finding no longer reproduces",
}

# Why a detection turned out to be right.
TRUE_POSITIVE_CLASSES = {
    "version-confirmed": "the version is stated by the product itself on the live host",
    "dynamic-confirmed": "the application demonstrably executes, not a static page",
    "behaviour-confirmed": "the response differs in a way only the vulnerability explains",
}


@dataclass
class AuditVerdict:
    signal_id: int
    host: str
    kind: str
    detail: str
    verdict: str = "unknown"        # true-positive | false-positive | unverifiable
    reason: str = ""
    evidence: str = ""
    checked_at: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {"signal_id": self.signal_id, "host": self.host, "kind": self.kind,
                "detail": self.detail[:300], "verdict": self.verdict,
                "reason": self.reason, "evidence": self.evidence[:500],
                "checked_at": self.checked_at}


def _fetch(url: str, *, timeout: float = 18.0) -> tuple[int, dict, str]:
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
    except Exception as exc:  # noqa: BLE001
        return -1, {}, str(exc)[:120]


def is_static_catchall(host: str) -> tuple[bool, str]:
    """Is the *WordPress install* statically served, or does it execute?

    A plain "every path returns the same body" test is wrong: many WordPress
    sites render their 404 through the theme, so an unknown path returns the
    home page byte for byte while PHP is clearly running. The distinction that
    matters is whether a PHP entry point produces dynamic output. Static
    catch-all is only concluded when the identical body appears AND no PHP
    entry point executes.
    """
    probe = "/h1ops-nonexistent-" + "9f3a7c"
    st1, _, b1 = _fetch("https://" + host + "/")
    st2, _, b2 = _fetch("https://" + host + probe)
    if st1 == -1 or st2 == -1:
        return False, ""
    same = st1 == st2 and len(b1) == len(b2) and b1[:2000] == b2[:2000]
    if not same:
        return False, ""
    runs, why = executes_php(host)
    if runs:
        return False, "identical bodies but PHP executes (%s)" % why[:80]
    return True, "identical %d-byte bodies and no PHP output" % len(b1)


def executes_php(host: str) -> tuple[bool, str]:
    """A PHP fatal error or a generated document proves the app runs."""
    for path, marker in (("/wp-links-opml.php", "<opml"),
                         ("/wp-includes/feed-rss2.php", "Fatal error"),
                         ("/?rest_route=/", '"namespace"')):
        st, _, body = _fetch("https://" + host + path)
        if st == 200 and marker in body:
            return True, "GET %s returned %s" % (path, marker)
    return False, "no dynamic WordPress output observed"


def behind_cache(host: str) -> tuple[bool, str]:
    st, hdrs, _ = _fetch("https://" + host + "/")
    if st == -1:
        return False, ""
    for key in ("x-cache", "cf-cache-status", "x-proxy-cache", "x-varnish", "age"):
        v = (hdrs.get(key) or "").lower()
        if v and ("hit" in v or key == "age"):
            return True, "%s: %s" % (key, v[:40])
    return False, ""


def waf_blocks_traversal(host: str) -> tuple[bool, str]:
    """Does the edge reject a ../ pattern while letting a bare .. through?"""
    base_url = "https://" + host + "/?page_id=2"
    st_ok, _, _ = _fetch(base_url)
    if st_ok == -1:
        return False, ""
    st_dots, _, _ = _fetch("https://" + host + "/?page_id=2&pagename=..")
    st_slash, _, _ = _fetch("https://" + host + "/?page_id=2&pagename=../")
    if st_dots == 200 and st_slash == 403:
        return True, "bare '..' -> %d but '../' -> %d" % (st_dots, st_slash)
    return False, ""


# Products whose version is normally only visible as an asset path such as
# /jquery-3.4.1.min.js. That is a real version, but it is a client-side library
# bundled into a page, not a server-side product with a reachable CVE surface.
CLIENT_SIDE = {"jquery", "bootstrap", "react", "angular", "vue", "lodash",
               "moment", "modernizr", "underscore", "d3"}


def host_alive(host: str) -> tuple[bool, str]:
    """Does the host answer at all? Unreachable is not the same as wrong."""
    st, _, _ = _fetch("https://" + host + "/", timeout=15.0)
    if st == -1:
        return False, "no response"
    return True, "HTTP %d" % st


def version_stated_by_product(host: str, product: str, version: str) -> tuple[bool, str]:
    """Is the version claimed by the product itself, not a bundled asset?

    Client-side libraries are excluded on purpose: their version is genuine but
    a jQuery CVE almost never translates into a reportable finding, so counting
    them as true positives inflates precision without producing work.
    """
    if product in CLIENT_SIDE:
        return False, "client-side library (%s); not a server-side CVE surface" % product

    if product != "wordpress":
        st, hdrs, body = _fetch("https://" + host + "/")
        if st == -1:
            return False, ""
        for hname in ("server", "x-powered-by", "x-generator"):
            v = hdrs.get(hname) or ""
            if version and version in v:
                return True, "%s: %s" % (hname, v[:80])
        # The header names the product but a different release: the host was
        # upgraded after the scan, which is a stale finding, not a misread.
        product_token = product.split()[-1].lower() if product else ""
        for hname in ("server", "x-powered-by", "x-generator"):
            v = (hdrs.get(hname) or "").lower()
            if product_token and product_token in v:
                return False, "does not state %s; header now says %s" % (
                    version, (hdrs.get(hname) or "")[:60])
        # Fall back to a self-declared generator meta tag for CMS products.
        m = re.search(r'<meta name="generator" content="([^"]{2,80})"', body)
        if m and product.lower() in m.group(1).lower() and version in m.group(1):
            return True, "meta generator: %s" % m.group(1)[:70]
        return False, ""
    st, _, body = _fetch("https://" + host + "/")
    if st == -1:
        return False, ""
    m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', body)
    if m and m.group(1) == version:
        return True, 'meta generator says WordPress %s' % version
    return False, "meta generator does not state %s" % version
