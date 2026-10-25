"""Confirmation steps: turn a candidate into a measured claim.

A candidate says "this looks wrong". A confirmation says "I re-observed it in a way
that would have failed if it were a coincidence". The difference matters because the
ledger only accepts confirmed findings, and because a report built on one ambiguous
response is the fastest way to spend a programme's goodwill.

Both network dependencies are injected rather than imported, so the rules can be
tested without touching a third party.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from kataha.core.models import Evidence
from kataha.services.webaudit import Observation, WebCandidate


class Fetcher(Protocol):
    def __call__(self, url: str, origin: str) -> Observation: ...


class Resolver(Protocol):
    def __call__(self, host: str) -> str | None: ...


@dataclass
class Verdict:
    candidate: WebCandidate
    confirmed: bool
    reason: str
    evidence: list[Evidence]
    # "independent" means a new observation could have failed. "static" means the
    # rule was re-read off the same response and therefore cannot fail, so it adds
    # no assurance. Collapsing the two would make every cookie candidate look as
    # trustworthy as a re-probed CORS reflection.
    strength: str = "independent"


# A second origin, different in every component, so a host that echoes the first by
# accident cannot echo this one too.
CONFIRM_ORIGIN = "https://kataha-confirm.invalid:8443"


def verify_cors(candidate: WebCandidate, fetch: Fetcher) -> Verdict:
    """Confirm origin reflection is dynamic rather than incidental.

    Two different origins are sent. Reflection is only real if both come back while
    credentials stay allowed; a static header that happened to match once would fail
    the second probe.
    """
    obs = fetch(candidate.url, CONFIRM_ORIGIN)
    allow = obs.header("access-control-allow-origin").strip()
    creds = obs.header("access-control-allow-credentials").strip().lower()
    reflected = allow == CONFIRM_ORIGIN
    ok = reflected and creds == "true"
    evidence = [
        Evidence(
            kind="verify",
            command="GET " + candidate.url + " with Origin: " + CONFIRM_ORIGIN,
            output="ACAO=" + repr(allow) + " ACAC=" + repr(creds),
            note="independent second origin",
        )
    ]
    if not ok:
        return Verdict(
            candidate,
            False,
            "the second origin was not reflected with credentials, so the first "
            "observation was not a dynamic reflection",
            evidence,
        )
    return Verdict(
        candidate,
        True,
        "two distinct origins are reflected with credentials allowed",
        evidence,
    )


# Provider domains whose dangling records are claimable. The CNAME is what makes a
# takeover real; the body signature alone only suggests it.
CLAIMABLE_SUFFIXES = (
    ".s3.amazonaws.com",
    ".s3-website",
    "github.io",
    "gitlab.io",
    "herokuapp.com",
    "myshopify.com",
    "pantheonsite.io",
    "surge.sh",
    "bitbucket.io",
    "readme.io",
    "zendesk.com",
    "helpscoutdocs.com",
)


def verify_takeover(candidate: WebCandidate, resolve: Resolver) -> Verdict:
    """Confirm that the host is a CNAME to a claimable provider."""
    host = candidate.url.split("//")[-1].split("/")[0].split(":")[0]
    target = resolve(host)
    evidence = [
        Evidence(
            kind="verify",
            command="resolve CNAME " + host,
            output=str(target),
            note="dangling record check",
        )
    ]
    if not target:
        return Verdict(
            candidate,
            False,
            "no CNAME target resolved, so the body signature is not backed by a "
            "dangling record",
            evidence,
        )
    low = target.lower().rstrip(".")
    if not any(low.endswith(suffix) or suffix in low for suffix in CLAIMABLE_SUFFIXES):
        return Verdict(
            candidate,
            False,
            "CNAME target " + repr(target) + " is not a claimable provider",
            evidence,
        )
    return Verdict(
        candidate,
        True,
        "CNAME points at " + repr(target) + ", a provider where the resource can be claimed",
        evidence,
    )


def verify_static(candidate: WebCandidate) -> Verdict:
    """Confirmation for candidates that need no new observation.

    A cookie or a secret is re-checked against the same response, so the verdict is
    about whether the rule's precondition still holds, not about the network.
    """
    evidence = [
        Evidence(
            kind="verify",
            command="re-evaluate rule preconditions",
            output=candidate.evidence,
            note="no additional request required",
        )
    ]
    if not candidate.evidence:
        return Verdict(candidate, False, "no evidence string was captured", evidence)
    return Verdict(candidate, True, "precondition holds on the recorded response", evidence, "static")


def confirm(
    candidate: WebCandidate,
    fetch: Fetcher | None = None,
    resolve: Resolver | None = None,
) -> Verdict:
    """Route a candidate to its confirmation step."""
    if candidate.pattern == "cors_credentials_reflection":
        if fetch is None:
            return Verdict(candidate, False, "no fetcher supplied; cannot re-probe", [])
        return verify_cors(candidate, fetch)
    if candidate.pattern == "subdomain_takeover":
        if resolve is None:
            return Verdict(candidate, False, "no resolver supplied; cannot check DNS", [])
        return verify_takeover(candidate, resolve)
    return verify_static(candidate)
