"""Subdomain takeover signatures."""

from __future__ import annotations

from kataha.services.webaudit import Observation, check_takeover


def _obs(body, status=404):
    return Observation(url="https://cdn.example.com", status=status, body=body)


def test_unclaimed_s3_bucket_is_flagged():
    out = check_takeover(_obs("<Error><Code>NoSuchBucket</Code></Error>"))
    assert out and out[0].pattern == "subdomain_takeover"
    assert out[0].severity_hint.value == "high"


def test_unclaimed_github_pages_is_flagged():
    out = check_takeover(_obs("There isn't a GitHub Pages site here."))
    assert out and out[0].pattern == "subdomain_takeover"


def test_a_generic_404_is_not_a_takeover():
    """Almost every host 404s; flagging that would be worthless."""
    assert check_takeover(_obs("<html><body>404 Not Found</body></html>")) == []


def test_an_empty_body_is_quiet():
    assert check_takeover(_obs("")) == []