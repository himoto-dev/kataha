"""Provenance can be attached after the fact, but only with evidence."""

import pytest

from kataha.adapters.store.sqlite_probe import SqliteProbeStore

def store(tmp_path) -> SqliteProbeStore:
    s = SqliteProbeStore(str(tmp_path / "probes.db"))
    s.record("host.example", "/a", 200, 100, kind="page", exists=True)
    s.record("host.example", "/b", 404, 0, kind="page", exists=False)
    return s

def test_rows_start_without_provenance(tmp_path):
    s = store(tmp_path)
    row = s.conn.execute(
        "SELECT programme FROM probes WHERE host = 'host.example'").fetchone()
    assert row["programme"] == ""
    s.close()

def test_attribution_sets_every_row_for_the_host(tmp_path):
    s = store(tmp_path)
    changed = s.attribute("host.example", "intigriti", "prog", "asset list, Tier 2")
    assert changed == 2
    rows = s.conn.execute(
        "SELECT DISTINCT programme FROM probes WHERE host = 'host.example'").fetchall()
    assert [r["programme"] for r in rows] == ["prog"]
    s.close()

def test_attribution_without_evidence_is_refused(tmp_path):
    # A guessed provenance would authorise a probe that was never authorised.
    s = store(tmp_path)
    with pytest.raises(ValueError, match="without evidence"):
        s.attribute("host.example", "intigriti", "prog")
    with pytest.raises(ValueError, match="without evidence"):
        s.attribute("host.example", "intigriti", "prog", "   ")
    s.close()

def test_attribution_leaves_other_hosts_alone(tmp_path):
    s = store(tmp_path)
    s.record("other.example", "/a", 200, 10, kind="page", exists=True)
    s.attribute("host.example", "intigriti", "prog", "asset list")
    row = s.conn.execute(
        "SELECT programme FROM probes WHERE host = 'other.example'").fetchone()
    assert row["programme"] == ""
    s.close()

def test_recording_again_does_not_erase_provenance(tmp_path):
    s = store(tmp_path)
    s.attribute("host.example", "intigriti", "prog", "asset list")
    s.record("host.example", "/a", 200, 120, kind="page", exists=True)
    row = s.conn.execute(
        "SELECT programme, bytes_read FROM probes WHERE host = 'host.example' AND path = '/a'"
    ).fetchone()
    assert row["programme"] == "prog"
    assert row["bytes_read"] == 120
    s.close()
