"""The ledger is only useful if its numbers cannot be collapsed.

Three stores held the same kinds of claim in three shapes, so no query could say
which row was current. The unified table carries source, observed_at and evidence
so that every row can be traced and re-checked.

Two properties matter more than the rest and are pinned here: an old report's
number keeps pointing at its row, and a re-scan that could not reach the host is
recorded as unverified rather than as confirmed or refuted.
"""

from __future__ import annotations

import pytest

from kataha.adapters.store.sqlite_ledger import VERDICTS, Ledger, Observation


@pytest.fixture
def ledger(tmp_path):
    instance = Ledger(str(tmp_path / "ledger.db"))
    yield instance
    instance.close()


def test_a_row_can_be_recorded_and_read_back(ledger):
    ident = ledger.record(Observation(
        target="https://a.example", title="a title", source="ledger",
        severity="medium", external_id="#54"))
    assert ident > 0
    assert ledger.rows()[0]["external_id"] == "#54"


def test_the_old_number_survives_the_move(ledger):
    """A report already sent cites #54; the row it names must not shift."""
    ledger.record(Observation(
        target="https://a.example", title="a title", source="ledger",
        external_id="#54"))
    ledger.record(Observation(
        target="https://b.example", title="another", source="ledger",
        external_id="#55"))
    numbers = {row["external_id"] for row in ledger.rows()}
    assert numbers == {"#54", "#55"}


def test_the_same_claim_twice_updates_instead_of_duplicating(ledger):
    first = ledger.record(Observation(
        target="https://a.example", title="t", source="ledger", severity="low"))
    second = ledger.record(Observation(
        target="https://a.example", title="t", source="ledger", severity="high"))
    assert first == second
    assert len(ledger.rows()) == 1
    assert ledger.rows()[0]["severity"] == "high"


def test_the_same_claim_from_two_sources_is_two_rows(ledger):
    """Who observed it is part of the claim."""
    ledger.record(Observation(
        target="https://a.example", title="t", source="ledger"))
    ledger.record(Observation(
        target="https://a.example", title="t", source="kataha"))
    assert len(ledger.rows()) == 2


def test_reproducing_a_claim_marks_it_verified(ledger):
    ident = ledger.record(Observation(
        target="https://a.example", title="t", source="ledger"))
    ledger.verify(ident, "reproduced", "same bytes as before")
    assert ledger.counts()["verified"] == 1
    assert ledger.counts()["verdicts"] == {"reproduced": 1}


def test_an_unreachable_re_scan_verifies_nothing(ledger):
    """The host being down is not evidence about the claim."""
    ident = ledger.record(Observation(
        target="https://a.example", title="t", source="ledger"))
    ledger.verify(ident, "unreachable", "connect timeout")
    counts = ledger.counts()
    assert counts["verified"] == 0
    assert counts["unverified"] == 1
    assert counts["verdicts"] == {"unreachable": 1}


def test_an_unknown_verdict_is_refused(ledger):
    ident = ledger.record(Observation(
        target="https://a.example", title="t", source="ledger"))
    with pytest.raises(ValueError):
        ledger.verify(ident, "probably")


def test_every_verdict_is_one_of_the_four():
    assert set(VERDICTS) == {"reproduced", "gone", "unreachable", "changed"}


def test_the_counts_separate_verified_from_unverified(ledger):
    a = ledger.record(Observation(
        target="https://a.example", title="one", source="ledger"))
    ledger.record(Observation(
        target="https://b.example", title="two", source="ledger"))
    ledger.verify(a, "gone")
    counts = ledger.counts()
    assert counts["observations"] == 2
    assert counts["verified"] == 1
    assert counts["unverified"] == 1


def test_rows_can_be_filtered_by_source_and_program(ledger):
    ledger.record(Observation(
        target="https://a.example", title="one", source="ledger", program="p1"))
    ledger.record(Observation(
        target="https://b.example", title="two", source="kataha", program="p2"))
    assert len(ledger.rows(source="ledger")) == 1
    assert len(ledger.rows(program="p2")) == 1
    assert ledger.rows(source="ledger")[0]["title"] == "one"
