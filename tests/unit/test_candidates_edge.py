"""Candidate generation against edge-only fingerprints."""

from __future__ import annotations

from kataha.services.candidates import from_fingerprint
from kataha.services.hunt import Fingerprint


def _fp(techs):
    return Fingerprint(url="https://app.example.com", status=200, technologies=list(techs))


def test_an_edge_provider_alone_produces_no_candidates():
    """Cloudflare is a CDN, not the application behind it."""
    assert from_fingerprint(_fp(["cloudflare"])) == []


def test_edge_is_ignored_but_the_origin_still_counts():
    got = from_fingerprint(_fp(["cloudflare", "nginx"]))
    assert got, "nginx should still drive candidates"
    for c in got:
        assert "cloudflare" not in c.software.lower()


def test_other_edges_are_also_ignored():
    for edge in ("akamai", "fastly", "cloudfront", "sucuri", "imperva"):
        assert from_fingerprint(_fp([edge])) == [], edge