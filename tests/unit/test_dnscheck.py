"""Takeover assessment: DNS alone or body alone must not confirm."""

from __future__ import annotations

import pytest

from kataha.services.dnscheck import CLAIMABLE, assess, candidate_for, provider_of
from kataha.services.webaudit import WebCandidate
from kataha.util.dns import DnsAnswer


def _answer(host="cdn.example.com", canonical="", addresses=("192.0.2.1",), error=""):
    return DnsAnswer(host=host, canonical=canonical, addresses=list(addresses), error=error)


def _body_hit(url="https://cdn.example.com"):
    return WebCandidate(
        pattern="subdomain_takeover", url=url, title="t", rationale="r", evidence="e"
    )


# -- provider matching -----------------------------------------------------


@pytest.mark.parametrize("suffix", sorted(CLAIMABLE))
def test_every_claimable_suffix_is_recognised(suffix):
    assert provider_of("thing." + suffix) is not None


def test_an_ordinary_host_is_not_a_provider():
    assert provider_of("edge.cdn.example.net") is None


# -- assessment ------------------------------------------------------------


def test_dns_and_body_together_confirm():
    v = assess("cdn.example.com", _answer(canonical="b.s3.amazonaws.com"), [_body_hit()])
    assert v.confirmed is True
    assert v.provider == "aws_s3"
    assert "can be registered" in v.reason


def test_dns_alone_does_not_confirm():
    """A CNAME to a provider is usually a live resource, not a finding."""
    v = assess("cdn.example.com", _answer(canonical="b.s3.amazonaws.com"), [])
    assert v.confirmed is False
    assert "live resource" in v.reason


def test_body_alone_does_not_confirm():
    """An unclaimed-looking page with no CNAME has nothing to claim."""
    v = assess("cdn.example.com", _answer(canonical=""), [_body_hit()])
    assert v.confirmed is False
    assert "no provider to claim" in v.reason


def test_a_non_claimable_target_does_not_confirm():
    v = assess("cdn.example.com", _answer(canonical="edge.cdn.example.net"), [_body_hit()])
    assert v.confirmed is False
    assert "not a claimable provider" in v.reason


def test_unresolvable_host_without_cname_is_not_confirmed():
    v = assess("gone.example.com", _answer(addresses=(), error="gaierror"), [])
    assert v.confirmed is False
    assert "nothing to claim" in v.reason


def test_candidate_is_built_only_when_confirmed():
    v = assess("cdn.example.com", _answer(canonical="b.s3.amazonaws.com"), [_body_hit()])
    c = candidate_for(v, "https://cdn.example.com")
    assert c is not None and c.severity_hint.value == "high"
    assert "dangling CNAME" in c.title


def test_no_candidate_when_not_confirmed():
    v = assess("cdn.example.com", _answer(canonical="b.s3.amazonaws.com"), [])
    assert candidate_for(v, "https://cdn.example.com") is None


# -- the dns answer itself -------------------------------------------------


def test_cname_is_the_canonical_name_when_it_differs():
    assert _answer(canonical="vimeo.com").cname == "vimeo.com"


def test_cname_is_empty_when_the_host_is_direct():
    a = _answer(host="vimeo.com", canonical="vimeo.com")
    assert a.cname == ""
