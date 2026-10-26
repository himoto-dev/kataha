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
          threshold: float = 0.85, baseline_status: int | None = None,
          shell_body: str = "") -> SoftVerdict:
    """Decide whether a response describes a path that exists.

    The baseline decides, not the status code. ccs.superdrug.com answers 403 with the
    same 6000-byte page for every path it does not serve, so treating 403 as evidence
    of a handled route made /hac/, /backoffice/ and /admin all look real at once --
    ten findings produced by one error page.

    A distinct body is the evidence. A refusal whose body matches the catch-all is
    the catch-all.
    """
    if status is None:
        return SoftVerdict(path, status, False, "no response")

    ratio = similarity(body, baseline_body)
    same_as_baseline = normalise(body) == normalise(baseline_body) or ratio >= threshold

    if same_as_baseline:
        # Whatever the status, this is the answer the site gives to everything.
        return SoftVerdict(path, status, False, "matches the catch-all", ratio)

    if status == 404:
        # www.superdrugmobile.com answers unknown paths with nginx HTML, but
        # /sales-portal-api/ answers with a JSON body carrying a requestId. Both are
        # 404 and both mean "no resource here", yet the second one comes from a
        # different server, and knowing that is how a hidden backend gets noticed.
        if body and not same_as_baseline:
            return SoftVerdict(path, status, False, "404 from another server", ratio)
        return SoftVerdict(path, status, False, "explicit 404")
    if status in (401, 403):
        # Refused, but with a response of its own, so the route is handled.
        return SoftVerdict(path, status, True, "refused with its own body", ratio)
    if status in (405, 400, 422):
        # Method Not Allowed, Bad Request and Unprocessable Entity are all answers
        # from a route that exists. my.account.posti.fi returned
        # 405 {"detail":"Method 'GET' is not supported."} for three API paths and the
        # judge called them absent because 405 was not in its list -- the strongest
        # possible evidence of existence read as absence.
        return SoftVerdict(path, status, True, "wrong method or input, route exists", ratio)
    if 200 <= status < 400 and shell_body:
        # www.superdrugmobile.com answers every client route with the same 661-byte
        # shell: /, /register/ and /activate are byte-identical. Against a 404
        # baseline all three looked like findings. A 200 that reproduces the
        # application shell is a client-side route, not a server endpoint.
        if similarity(body, shell_body) >= threshold:
            return SoftVerdict(path, status, False, "the application shell, not a route",
                               similarity(body, shell_body))

    if 200 <= status < 400:
        # my.account.posti.fi/api/preverifyemail answered 200 with Content-Length 0
        # and no content type. The route exists and carries no data, which is not
        # the same as a route that returns something -- a reader chasing an
        # unauthenticated endpoint deserves to know which one this is.
        if not (body or "").strip():
            return SoftVerdict(path, status, True, "empty 200, route exists, no body", ratio)
        return SoftVerdict(path, status, True, "differs from the catch-all", ratio)
    return SoftVerdict(path, status, False, "status " + str(status), ratio)


def baseline_path() -> str:
    """A path that cannot exist, used to learn the app's catch-all answer."""
    return "/kataha-nonexistent-" + hashlib.sha256(b"kataha").hexdigest()[:12]
