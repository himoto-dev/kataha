"""A violation that does not reproduce is not a finding.

The two false breaks this project produced were both caught by hand. This module
makes the second look part of the pipeline, so the catching is not a matter of
whether the operator remembered to be suspicious.
"""

from __future__ import annotations

from kataha.services.confirm import Confirmation, confirm, summarise
from kataha.services.invariants import Invariant, Sample, Verdict, by_id


def _sample(name, value):
    return Sample(name, value)


def _broken():
    return [_sample("a", (100, 60))]


def _intact():
    return [_sample("a", (100, 100))]


def test_a_holding_invariant_is_not_retaken():
    calls = []

    def retake():
        calls.append(1)
        return _intact()

    result = confirm(by_id("content_length_equals_body"), _intact(), retake)
    assert result.state == "held"
    assert calls == []


def test_a_break_that_reproduces_is_confirmed():
    result = confirm(by_id("content_length_equals_body"), _broken(), _broken)
    assert result.confirmed is True
    assert result.state == "confirmed"
    assert "reproduced" in result.detail


def test_a_break_that_does_not_reproduce_is_refuted():
    result = confirm(by_id("content_length_equals_body"), _broken(), _intact)
    assert result.refuted is True
    assert result.state == "refuted"
    assert "did not reproduce" in result.detail


def test_a_retake_that_cannot_settle_leaves_it_unsettled():
    empty: list[Sample] = []

    def retake():
        return empty

    invariant = Invariant(
        id="needs-two",
        statement="needs two samples",
        why="test",
        check=lambda samples: (samples[0].value == samples[1].value, ""),
        needs=2,
    )
    result = confirm(invariant, _broken(), retake)
    assert result.state == "unsettled"
    assert result.confirmed is False


def test_the_first_verdict_is_kept_even_when_refuted():
    """The original claim stays in the record; only its status changes."""
    result = confirm(by_id("content_length_equals_body"), _broken(), _intact)
    assert result.verdict.holds is False
    assert result.state == "refuted"


def test_the_summary_separates_confirmed_from_refuted():
    items = [
        Confirmation(Verdict("a", "s", False), "confirmed"),
        Confirmation(Verdict("b", "s", False), "refuted"),
        Confirmation(Verdict("c", "s", True), "held"),
    ]
    data = summarise(items)
    assert data["confirmed"] == ["a"]
    assert data["refuted"] == ["b"]
    assert data["states"] == {"confirmed": 1, "refuted": 1, "held": 1}


def test_an_attempts_count_is_recorded():
    result = confirm(by_id("content_length_equals_body"), _broken(), _broken, attempts=3)
    assert result.attempts == 2
