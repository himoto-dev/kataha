"""Analog targets with no repository add nothing to the affinity pass."""

from __future__ import annotations

from kataha.core.models import AnalogTarget
from kataha.services.candidates import from_fingerprint
from kataha.services.hunt import Fingerprint


def _fp(techs):
    return Fingerprint(url="https://app.example.com", status=200, technologies=list(techs))


def test_repo_less_target_does_not_duplicate_an_affinity_candidate():
    plain = from_fingerprint(_fp(["nextjs"]))
    with_corpus = from_fingerprint(
        _fp(["nextjs"]),
        [AnalogTarget(pattern="authz_gap", repo="", hypothesis="from a corpus advisory")],
    )
    assert len(with_corpus) == len(plain)


def test_a_named_repo_still_adds_its_hypothesis():
    got = from_fingerprint(
        _fp(["nextjs"]),
        [AnalogTarget(pattern="authz_gap", repo="vercel/next.js", hypothesis="check api routes")],
    )
    assert any("vercel/next.js" in c.title for c in got)
