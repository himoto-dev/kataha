"""A host that cannot be traced to a programme cannot be probed again.

The probe store recorded what was asked and what answered, and never whose it
was. That was invisible until a host needed a second look: booking.mjrtheatres.com
had 84 paths recovered from its bundle and no way to establish which programme
would authorise probing them, because the answer had never been written down.

Provenance is now a column. Rows written before it existed keep an empty value,
which is the honest record of a gap rather than a guess at what it might have
been.
"""

from __future__ import annotations

import pytest

from kataha.adapters.store.sqlite_probe import SqliteProbeStore


@pytest.fixture
def store(tmp_path):
    instance = SqliteProbeStore(str(tmp_path / "p.db"))
    yield instance
    instance.close()


def test_a_probe_can_record_whose_it_is(store):
    store.record("a.example", "/x", 200, 10, "source_map", True,
                 platform="intigriti", programme="postibugbounty")
    store.commit()
    row = store.hits()[0]
    assert row["platform"] == "intigriti"
    assert row["programme"] == "postibugbounty"


def test_a_probe_without_provenance_records_an_empty_value(store):
    store.record("b.example", "/y", 200, 10, "env_file", True)
    store.commit()
    row = store.hits()[0]
    assert row["programme"] == ""


def test_the_schema_carries_both_columns(store):
    columns = {r[1] for r in store.conn.execute("PRAGMA table_info(probes)")}
    assert "platform" in columns
    assert "programme" in columns


def test_an_existing_database_is_migrated_in_place(tmp_path):
    """A store written before provenance existed must still open."""
    import sqlite3

    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE probes (host TEXT NOT NULL, path TEXT NOT NULL, "
        "status INTEGER, bytes_read INTEGER NOT NULL DEFAULT 0, "
        "kind TEXT NOT NULL DEFAULT 0, exists_flag INTEGER NOT NULL DEFAULT 0, "
        "snippet TEXT NOT NULL DEFAULT 0, first_seen REAL NOT NULL, "
        "last_seen REAL NOT NULL, PRIMARY KEY (host, path))"
    )
    conn.execute(
        "INSERT INTO probes VALUES ('old.example', '/z', 200, 5, 'env_file', 1, '', 1.0, 2.0)"
    )
    conn.commit()
    conn.close()

    migrated = SqliteProbeStore(path)
    try:
        columns = {r[1] for r in migrated.conn.execute("PRAGMA table_info(probes)")}
        assert "programme" in columns
        rows = migrated.hits()
        assert len(rows) == 1
        assert rows[0]["programme"] == ""
    finally:
        migrated.close()
