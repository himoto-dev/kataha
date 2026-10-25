"""Detect when an edge WAF rejected the probe instead of the application.

A 403 after a payload does not mean the payload was blocked from reaching the
app in a way that proves safety, and it certainly is not a vulnerability. It
means the test was inconclusive at the edge. Recording that separately keeps
WAF noise out of the candidate pool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Response shapes that indicate an edge block rather than an application reply.
WAF_SIGNATURES = (
    (r"<title>\s*403 Forbidden\s*</title>", "generic-403-page"),
    (r"Access Denied", "access-denied"),
    (r"The request could not be satisfied", "cloudfront"),
    (r"errors\.edgesuite\.net", "akamai"),
    (r"Attention Required! \| Cloudflare", "cloudflare"),
    (r"cf-error-details", "cloudflare"),
    (r"Request blocked", "generic-block"),
    (r"Web Application Firewall", "waf-brand"),
    (r"incapsula", "imperva"),
    (r"Reference #\d+\.[0-9a-f]+", "imperva-ref"),
)

# A block page is usually much larger than an app error, or has none of the
# app's own markup. The size check catches oversized canned pages.
BLOCK_MIN_LENGTH = 80_000


@dataclass
class WafVerdict:
    blocked: bool = False
    signature: str = ""
    status: int = 0
    evidence: str = ""

    def as_dict(self) -> dict:
        return {"blocked": self.blocked, "signature": self.signature,
                "status": self.status, "evidence": self.evidence[:300]}


def detect(status: int, body: str, *, baseline_status: int = 0,
           baseline_length: int = 0) -> WafVerdict:
    """Was this response an edge block rather than an application answer?"""
    v = WafVerdict(status=status)
    if status == -1:
        return v

    body = body or ""
    for pattern, name in WAF_SIGNATURES:
        if re.search(pattern, body, re.I):
            v.blocked = True
            v.signature = name
            idx = max(0, re.search(pattern, body, re.I).start() - 80)
            v.evidence = body[idx: idx + 300]
            return v

    # A new 403 with a body far larger than the baseline is a canned block page.
    if status == 403 and baseline_status and baseline_status != 403:
        if baseline_length and len(body) > max(baseline_length * 2, BLOCK_MIN_LENGTH):
            v.blocked = True
            v.signature = "oversized-403"
            v.evidence = "403 with %d-byte body vs %d-byte baseline" % (
                len(body), baseline_length)
            return v

    return v


def is_inconclusive(v: WafVerdict) -> bool:
    """A blocked probe proves nothing either way."""
    return v.blocked
