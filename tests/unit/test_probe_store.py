"""A sweep should not ask the same question twice.

Seventy hosts cost 552 requests, and the next sweep over the same programme asked all
of them again. A recorded answer is stable for days, so the second sweep asks only
what is new. The table also makes the denominator checkable: "1210 paths looked at"
is a claim you can count.
"""

from __future__ import annotations

from kataha.adapters.store.sqlite_probe import SqliteProbeStore


def _store(tmp_path) -> SqliteProbeStore:
    return SqliteProbeStore(str(tmp_path / "probes.db"))


def test_a_recorded_path_is_seen_and_an_unrecorded_one_is_not(tmp_path):
    store = _store(tmp_path)
    store.record("h.example", "/.env", 404, 0, "env_file", False)
    store.commit()
    assert store.seen("h.example", "/.env") is True
    assert store.seen("h.example", "/config.json") is False
    assert store.seen("other.example", "/.env") is False
    store.close()


def test_recording_twice_updates_rather_than_duplicates(tmp_path):
    store = _store(tmp_path)
    store.record("h.example", "/.env", 404, 0, "env_file", False)
    store.record("h.example", "/.env", 200, 557, "env_file", True, "A=1")
    store.commit()
    assert store.counts()["paths"] == 1
    assert store.counts()["hits"] == 1
    store.close()


def test_only_a_non_meta_hit_counts_as_interesting(tmp_path):
    """A robots.txt is a hit and is not a finding."""
    store = _store(tmp_path)
    store.record("h.example", "/robots.txt", 200, 40, "meta", True)
    store.record("h.example", "/config.json", 200, 900, "framework_config", True)
    store.commit()
    counts = store.counts()
    assert counts["hits"] == 2
    assert counts["interesting"] == 1
    store.close()


def test_the_hit_rate_is_computed_from_the_paths_on_record(tmp_path):
    store = _store(tmp_path)
    for i in range(4):
        store.record("h.example", "/absent" + str(i), 404, 0, "absent", False)
    store.record("h.example", "/.env", 200, 557, "env_file", True)
    store.commit()
    assert store.counts()["hit_rate"] == 20.0
    store.close()


def test_an_empty_store_reports_a_zero_rate_not_a_crash(tmp_path):
    store = _store(tmp_path)
    counts = store.counts()
    store.close()
    assert counts == {"paths": 0, "hosts": 0, "refused": 0, "hits": 0,
                      "interesting": 0, "hit_rate": 0.0}


def test_hits_list_excludes_meta_rows(tmp_path):
    store = _store(tmp_path)
    store.record("h.example", "/robots.txt", 200, 40, "meta", True)
    store.record("h.example", "/.env", 200, 557, "env_file", True)
    store.commit()
    paths = [row["path"] for row in store.hits()]
    assert paths == ["/.env"]
    store.close()


def test_hosts_are_listed_once_each(tmp_path):
    store = _store(tmp_path)
    store.record("a.example", "/.env", 404, 0, "absent", False)
    store.record("a.example", "/config.json", 404, 0, "absent", False)
    store.record("b.example", "/.env", 404, 0, "absent", False)
    store.commit()
    assert store.hosts() == {"a.example", "b.example"}
    store.close()
