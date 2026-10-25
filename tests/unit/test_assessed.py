"""Wrap and barriers are different from answers.

A retry with full browser headers changed none of the eight blocked assets in the
first classified sweep, so the block is about this vantage point rather than the
request shape. The distinction that matters for coverage is therefore assessed
versus unassessed, not alive versus dead.
"""

from __future__ import annotations

import pytest

from kataha.services.survey import AssetSurvey, summarise


def _s(cls: str) -> AssetSurvey:
    s = AssetSurvey(platform="p", program="q", identifier="a.example")
    s.resolves = True
    s.tcp_open = True
    s.status = 200
    s.response_class = cls
    return s


@pytest.mark.parametrize("cls", ["answer", "missing"])
def test_an_answer_or_a_404_teaches_something(cls):
    assert _s(cls).assessed is True


@pytest.mark.parametrize("cls", ["blocked", "denied", "fault", ""])
def test_a_refusal_by_the_edge_teaches_nothing_about_the_host(cls):
    assert _s(cls).assessed is False


def test_the_summary_separates_the_two():
    surveys = [_s("answer"), _s("missing"), _s("blocked"), _s("denied")]
    data = summarise(surveys)
    assert data["assessed"] == 2
    assert data["unassessed"] == 2


def test_an_asset_with_no_class_is_neither():
    s = AssetSurvey(platform="p", program="q", identifier="a.example")
    data = summarise([s])
    assert data["assessed"] == 0
    assert data["unassessed"] == 0
