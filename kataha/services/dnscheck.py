"""Takeover assessment that joins DNS with the served body.

Two independent signals have to agree before this is worth reporting:

* the host is a CNAME whose target is a provider where an unclaimed resource can be
  claimed, and
* the response body carries that provider's "no such resource" message.

Either alone is common and harmless. Together they mean whoever registers the
resource answers for the host.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from kataha.core.models import Severity
from kataha.services.webaudit import WebCandidate
from kataha.util.dns import DnsAnswer


class Resolver(Protocol):
    def __call__(self, host: str) -> DnsAnswer: ...


CLAIMABLE = {
    "s3.amazonaws.com": "aws_s3",
    "s3-website": "aws_s3",
    "github.io": "github_pages",
    "gitlab.io": "gitlab_pages",
    "herokuapp.com": "heroku",
    "myshopify.com": "shopify",
    "pantheonsite.io": "pantheon",
    "surge.sh": "surge",
    "bitbucket.io": "bitbucket",
    "readme.io": "readme",
    "zendesk.com": "zendesk",
    "helpscoutdocs.com": "helpscout",
}


def provider_of(target: str) -> str | None:
    low = (target or "").lower().rstrip(".")
    for suffix, provider in CLAIMABLE.items():
        if low.endswith(suffix) or suffix in low:
            return provider
    return None


@dataclass
class DnsVerdict:
    host: str
    confirmed: bool
    reason: str
    cname: str = ""
    provider: str = ""


def assess(host: str, answer: DnsAnswer, body_hits: list[WebCandidate]) -> DnsVerdict:
    """Decide whether the DNS and the body agree that a takeover is live."""
    cname = answer.cname
    provider = provider_of(cname) if cname else None
    body_takeover = [h for h in body_hits if h.pattern == "subdomain_takeover"]

    if not cname:
        if not answer.resolves:
            return DnsVerdict(
                host,
                False,
                "host does not resolve; without a CNAME target there is nothing to "
                "claim and the name may simply be retired",
            )
        return DnsVerdict(host, False, "host resolves directly, so there is no provider to claim")

    if provider is None:
        return DnsVerdict(host, False, f"CNAME target {cname!r} is not a claimable provider", cname)

    if not body_takeover:
        return DnsVerdict(
            host,
            False,
            f"CNAME points at {provider} but the body did not carry that provider's "
            f"unclaimed-resource message, so the most likely reading is a live resource",
            cname,
            provider,
        )

    return DnsVerdict(
        host,
        True,
        f"CNAME points at {provider} and the body carries its unclaimed-resource "
        f"message: the resource can be registered and would then answer for this host",
        cname,
        provider,
    )


def candidate_for(verdict: DnsVerdict, url: str) -> WebCandidate | None:
    if not verdict.confirmed:
        return None
    return WebCandidate(
        pattern="subdomain_takeover",
        url=url,
        title=f"{verdict.host} is a dangling CNAME to {verdict.provider}",
        rationale=verdict.reason,
        evidence=f"CNAME {verdict.host} -> {verdict.cname}",
        severity_hint=Severity.HIGH,
    )
