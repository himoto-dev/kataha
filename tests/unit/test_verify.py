"""Verification: the second observation must be able to fail.

Each test fixes both directions: a real defect confirms, a coincidence does not.
"""

from __future__ import annotations

import pytest

from kataha.services.verify import (
    CLAIMABLE_SUFFIXES,
    CONFIRM_ORIGIN,
    confirm,
    verify_cors,
    verify_static,
    verify_takeover,
)
from kataha.services.webaudit import Observation, WebCandidate


def _cand(pattern="cors_credentials_reflection", evidence="orig"):
    return WebCandidate(
        pattern=pattern,
        url="https://app.example.com/x",
        title="t",
        rationale="r",
        evidence=evidence,
    )


def _fetch_returning(acao, acac=None):
    headers = {}
    if acao is not None:
        headers["access-control-allow-origin"] = acao
    if acac is not None:
        headers["access-control-allow-credentials"] = acac

    def _fetch(url, origin):
        assert origin == CONFIRM_ORIGIN
        return Observation(url=url, status=200, headers=headers)

    return _fetch


# -- CORS -----------------------------------------------------------------


def test_cors_confirms_when_the_second_origin_is_also_reflected():
    v = verify_cors(_cand(), _fetch_returning(CONFIRM_ORIGIN, "true"))
    assert v.confirmed is True
    assert "two distinct origins" in v.reason
    assert v.evidence and v.evidence[0].kind == "verify"


def test_cors_is_rejected_when_the_header_is_static():
    """A fixed ACAO that matched the first probe must fail here."""
    v = verify_cors(_cand(), _fetch_returning("https://app.example.com", "true"))
    assert v.confirmed is False
    assert "not a dynamic reflection" in v.reason


def test_cors_is_rejected_without_credentials_on_the_second_probe():
    v = verify_cors(_cand(), _fetch_returning(CONFIRM_ORIGIN, None))
    assert v.confirmed is False


def test_cors_without_a_fetcher_is_not_confirmed():
    v = confirm(_cand())
    assert v.confirmed is False
    assert "no fetcher" in v.reason


# -- takeover -------------------------------------------------------------


def _resolver(target):
    def _resolve(host):
        assert host == "app.example.com"
        return target

    return _resolve


def test_takeover_confirms_on_a_claimable_cname():
    v = verify_takeover(_cand("subdomain_takeover"), _resolver("bucket.s3.amazonaws.com."))
    assert v.confirmed is True
    assert "can be claimed" in v.reason


@pytest.mark.parametrize("suffix", CLAIMABLE_SUFFIXES)
def test_every_listed_suffix_confirms(suffix):
    v = verify_takeover(_cand("subdomain_takeover"), _resolver("x" + suffix + "."))
    assert v.confirmed is True, suffix


def test_takeover_rejects_a_non_claimable_target():
    v = verify_takeover(_cand("subdomain_takeover"), _resolver("edge.cdn.example.net"))
    assert v.confirmed is False
    assert "not a claimable provider" in v.reason


def test_takeover_rejects_when_nothing_resolves():
    v = verify_takeover(_cand("subdomain_takeover"), _resolver(None))
    assert v.confirmed is False
    assert "no CNAME target" in v.reason


# -- static ---------------------------------------------------------------


def test_static_candidate_confirms_on_recorded_evidence():
    v = verify_static(_cand("weak_cookie", evidence="session=abc; Path=/"))
    assert v.confirmed is True


def test_static_candidate_without_evidence_is_rejected():
    v = verify_static(_cand("weak_cookie", evidence=""))
    assert v.confirmed is False


def test_confirm_routes_each_pattern():
    assert confirm(_cand("weak_cookie", "x")).confirmed is True
    assert confirm(_cand("subdomain_takeover", "x")).confirmed is False  # no resolver
