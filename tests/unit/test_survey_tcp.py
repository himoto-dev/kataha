"""Reachability is three facts, not two.

A name that does not resolve is absent. A name that resolves and then times out on
both 80 and 443 is filtered from this vantage point. A name that answers is alive.
Collapsing the middle case into "dead" turns a network boundary into a claim about
the target.
"""

from __future__ import annotations

from kataha.services.survey import AssetSurvey


def _s() -> AssetSurvey:
    return AssetSurvey(platform="p", program="q", identifier="a.example")


def test_a_filtered_host_is_not_a_dead_host():
    s = _s()
    s.resolves = True
    s.tcp_open = False
    s.tcp_note = "443 timed out, 80 timed out"
    assert s.verdict == "filtered"


def test_an_unresolved_host_is_still_no_dns():
    s = _s()
    s.resolves = False
    assert s.verdict == "no_dns"


def test_an_open_port_without_an_http_answer_is_no_http():
    s = _s()
    s.resolves = True
    s.tcp_open = True
    assert s.verdict == "no_http"


def test_an_answered_request_is_alive():
    s = _s()
    s.resolves = True
    s.tcp_open = True
    s.status = 200
    assert s.verdict == "alive"


def test_filtered_wins_over_a_probe_error():
    """A timeout recorded as an error must still read as filtered, not broken."""
    s = _s()
    s.resolves = True
    s.tcp_open = False
    s.error = "no response on https or http"
    assert s.verdict == "filtered"
