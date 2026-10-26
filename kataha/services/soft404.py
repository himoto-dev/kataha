"""Tell a real path from a catch-all.

A single-page application answers 200 with its shell for every path it does not
know. Probing appt-uat.healthclinics.superdrug.com returned 200 for "/api/health"
and 200 for "/.env", both with the same 400-byte HTML, and a status-code check
would have called that two findings.

The comparison that works is against the site's own answer to a path that certainly
does not exist: if the candidate body matches that baseline, the candidate does not
exist either, whatever the status says.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

# Enough of a body to tell pages apart without holding whole responses.
SAMPLE = 8192


def normalise(body: str) -> str:
    """Strip what changes between two renders of the same page."""
    text = (body or "")[:SAMPLE]
    text = re.sub(r'name="csrf[^"]*"[^>]*value="[^"]*"', "", text, flags=re.I)
    text = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>", text, flags=re.I)
    text = re.sub(r"\b\d{10,}\b", "<num>", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def fingerprint(body: str) -> str:
    return hashlib.sha256(normalise(body).encode("utf-8", "replace")).hexdigest()[:16]


def similarity(a: str, b: str) -> float:
    """How alike two bodies are, from 0 to 1.

    The first version asked whether the shorter body appeared inside the longer one,
    which fails the moment the difference is an insertion in the middle: a shell with
    a promo div added is not a substring of the shell, so a near-copy scored 0.0 and
    would have been reported as a real page.
    """
    left, right = normalise(a), normalise(b)
    if not left or not right:
        return 0.0
    if left == right:
        return 1.0
    import difflib

    return difflib.SequenceMatcher(None, left, right, autojunk=False).ratio()


@dataclass
class SoftVerdict:
    path: str
    status: int | None
    exists: bool
    reason: str
    similarity: float = 0.0

    @property
    def suspicious(self) -> bool:
        return self.status == 200 and not self.exists


def judge(path: str, status: int | None, body: str, baseline_body: str,
          threshold: float = 0.85) -> SoftVerdict:
    """Decide whether a 200 means the path exists or the app answered anyway."""
    if status is None:
        return SoftVerdict(path, status, False, "no response")
    if status == 404:
        return SoftVerdict(path, status, False, "explicit 404")
    if status in (401, 403):
        # A refusal is evidence the path is handled, even if it is not readable.
        return SoftVerdict(path, status, True, "refused, so handled")
    if status != 200:
        return SoftVerdict(path, status, False, "status " + str(status))
    ratio = similarity(body, baseline_body)
    if normalise(body) and normalise(body) == normalise(baseline_body):
        return SoftVerdict(path, status, False, "identical to the catch-all", ratio)
    if ratio >= threshold:
        return SoftVerdict(path, status, False, "matches the catch-all", ratio)
    return SoftVerdict(path, status, True, "differs from the catch-all", ratio)


def baseline_path() -> str:
    """A path that cannot exist, used to learn the app's catch-all answer."""
    return "/kataha-nonexistent-" + hashlib.sha256(b"kataha").hexdigest()[:12]
