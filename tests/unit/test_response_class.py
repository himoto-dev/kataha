"""A blocked request is not a clean asset.

A Cloudflare 403 says the edge refused the request. Recording that as "nothing
found" turns a WAF into a clean bill of health for the host behind it, and every
later stage inherits the mistake.
"""

from __future__ import annotations

import pytest

from kataha.services.survey import classify


@pytest.mark.parametrize(
    "status,headers,body,expected",
    [
        (200, {}, "", "answer"),
        (204, {}, "", "answer"),
        (301, {"Location": "/x"}, "", "answer"),
        (403, {"cf-ray": "8a1b"}, "", "blocked"),
        (403, {}, "Just a moment...", "blocked"),
        (403, {}, "Checking your browser before accessing", "blocked"),
        (503, {"Server": "cloudflare"}, "Attention Required", "blocked"),
        (429, {"cf-ray": "1"}, "", "blocked"),
        (403, {"Server": "nginx"}, "Forbidden", "denied"),
        (401, {}, "", "denied"),
        (404, {}, "", "missing"),
        (500, {"Server": "nginx"}, "boom", "fault"),
        (502, {}, "", "fault"),
        (None, {}, "", "none"),
    ],
)
def test_a_response_is_classified_by_what_it_says_about_the_asset(
    status, headers, body, expected
):
    assert classify(status, headers, body) == expected


def test_an_edge_header_outranks_the_status_code():
    """The same 403 means different things with and without a WAF in front."""
    assert classify(403, {"cf-ray": "x"}, "") == "blocked"
    assert classify(403, {}, "") == "denied"


def test_the_challenge_body_is_enough_without_an_edge_header():
    assert classify(403, {}, "Please complete the security check") == "blocked"
