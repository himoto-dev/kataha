"""The ledger's own count was hiding two thirds of its candidates.

Seven rows in the candidates table, and counts() said one: a row with confirmed=0 is
neither "candidate" nor "confirmed", so it fell through both labels. The same absent
distinction this project keeps catching in other people's software, found here in its
own bookkeeping.
"""

from __future__ import annotations

from kataha.adapters.store.sqlite_hunt import SqliteHuntStore


def _store(tmp_path) -> SqliteHuntStore:
    return SqliteHuntStore(str(tmp_path / "hunt.db"))


def test_the_three_candidate_states_are_counted_apart(tmp_path):
    store = _store(tmp_path)
    store.record_candidate(pattern="p", url="https://a", title="unverified")
    store.record_candidate(pattern="p", url="https://b", title="confirmed",
                           confirmed=True)
    store.record_candidate(pattern="p", url="https://c", title="dismissed",
                           confirmed=False, reason="no impact")
    counts = store.counts()
    store.close()
    assert counts["candidate_unverified"] == 1
    assert counts["candidate_confirmed"] == 1
    assert counts["candidate_dismissed"] == 1
    assert counts["candidates_total"] == 3


def test_an_empty_ledger_reports_no_candidate_keys(tmp_path):
    store = _store(tmp_path)
    counts = store.counts()
    store.close()
    assert counts["candidates_total"] == 0
    assert "candidate_confirmed" not in counts


def test_the_total_never_disagrees_with_the_parts(tmp_path):
    store = _store(tmp_path)
    for i in range(4):
        store.record_candidate(pattern="p", url="https://h" + str(i), title="t")
    counts = store.counts()
    store.close()
    parts = (
        counts.get("candidate_unverified", 0)
        + counts.get("candidate_confirmed", 0)
        + counts.get("candidate_dismissed", 0)
    )
    assert parts == counts["candidates_total"]
