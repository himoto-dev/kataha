"""Candidate funnel: the measurement the tool is judged by.

A precision that only counts confirmed findings can only rise. The denominator has
to hold the candidates that were thrown away.
"""

from __future__ import annotations

import pytest

from kataha.adapters.store.sqlite_hunt import SqliteHuntStore


@pytest.fixture()
def store(tmp_path):
    s = SqliteHuntStore(tmp_path / "hunt.db")
    yield s
    s.close()


def test_empty_funnel_is_zero_not_division_by_zero(store):
    f = store.funnel()
    assert f["candidates"] == 0
    assert f["judged"] == 0
    assert f["candidate_precision"] == 0.0


def test_confirmed_and_rejected_both_enter_the_denominator(store):
    store.record_candidate("weak_cookie", "https://a", "t1", confirmed=True, strength="static")
    store.record_candidate("weak_cookie", "https://b", "t2", confirmed=False, strength="static")
    f = store.funnel()
    assert f["candidates"] == 2
    assert f["judged"] == 2
    assert f["confirmed"] == 1
    assert f["candidate_precision"] == 0.5


def test_unverified_candidates_do_not_count_as_judged(store):
    store.record_candidate("exposed_secret", "https://a", "t1", confirmed=None)
    f = store.funnel()
    assert f["candidates"] == 1
    assert f["judged"] == 0
    assert f["by_pattern"]["exposed_secret"]["unverified"] == 1


def test_independent_verifications_are_counted_separately(store):
    store.record_candidate("cors_credentials_reflection", "https://a", "t1",
                           confirmed=True, strength="independent")
    store.record_candidate("weak_cookie", "https://b", "t2",
                           confirmed=True, strength="static")
    f = store.funnel()
    assert f["by_pattern"]["cors_credentials_reflection"]["independent"] == 1
    assert f["by_pattern"]["weak_cookie"]["independent"] == 0


def test_recording_the_same_candidate_twice_updates_it(store):
    store.record_candidate("weak_cookie", "https://a", "t1", confirmed=None)
    store.record_candidate("weak_cookie", "https://a", "t1", confirmed=False, strength="static")
    f = store.funnel()
    assert f["candidates"] == 1
    assert f["judged"] == 1
    assert f["by_pattern"]["weak_cookie"]["rejected"] == 1
