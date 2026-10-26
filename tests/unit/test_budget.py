"""A job that outlives its budget is killed, not awaited."""

import time

import pytest

from kataha.core import budget

def test_a_fresh_budget_is_not_exhausted():
    b = budget.Budget(seconds=600)
    assert not b.exhausted
    assert b.remaining > 0

def test_a_zero_budget_is_refused():
    with pytest.raises(ValueError, match="must be positive"):
        budget.Budget(seconds=0)

def test_a_negative_budget_is_refused():
    with pytest.raises(ValueError):
        budget.Budget(seconds=-1)

def test_next_wait_is_capped_below_the_budget():
    # A 3600s budget must still not block one poll for an hour.
    b = budget.Budget(seconds=3600)
    assert b.next_wait_ms() == int(budget.MAX_SINGLE_WAIT_S * 1000)

def test_next_wait_is_zero_when_exhausted():
    b = budget.Budget(seconds=0.01, started=time.monotonic() - 1)
    assert b.exhausted
    assert b.next_wait_ms() == 0

def test_verdict_collects_a_finished_job_even_when_late():
    # A job that finished is collected whatever the clock says: the work is done.
    b = budget.Budget(seconds=1, started=time.monotonic() - 100)
    assert b.verdict("completed") == "collect"
    assert b.verdict("killed") == "collect"

def test_verdict_kills_a_running_job_past_its_budget():
    b = budget.Budget(seconds=1, started=time.monotonic() - 100)
    assert b.verdict("running") == "kill"

def test_verdict_waits_inside_the_budget():
    assert budget.Budget(seconds=600).verdict("running") == "wait"

def test_wait_is_accumulated_and_refuses_negative():
    b = budget.Budget(seconds=600)
    b.record_wait(2.5)
    b.record_wait(1.5)
    assert b.waited == pytest.approx(4.0)
    with pytest.raises(ValueError):
        b.record_wait(-1)

def test_the_default_matches_the_measurement():
    # Nine of 51 historical jobs ran past ten minutes; the default is that line.
    assert budget.DEFAULT_BUDGET_S == 600.0
    assert budget.MAX_SINGLE_WAIT_S <= budget.DEFAULT_BUDGET_S
