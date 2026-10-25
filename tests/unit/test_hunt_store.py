"""Hunt store tests: persistence, precision accounting, legacy import.

Uses a temporary database. No network, no shared state.
"""

from __future__ import annotations

import sqlite3

import pytest

from kataha.adapters.store.sqlite_hunt import SqliteHuntStore
from kataha.core.models import Evidence, Finding, FindingStatus, RejectReason, Severity


@pytest.fixture()
def store(tmp_path):
    s = SqliteHuntStore(tmp_path / "hunt.db")
    yield s
    s.close()


def _finding(title="t", target="example.com", **kw):
    kw.setdefault("vuln_class", "test")
    return Finding(title=title, target=target, **kw)


def test_add_and_get_roundtrip(store):
    f = _finding(
        severity=Severity.HIGH,
        status=FindingStatus.CONFIRMED,
        affected_versions="1.0.0 - 2.0.0",
        version_evidence="git tag --contains abc123",
        evidence=[Evidence(kind="request", command="curl ...", output="500")],
    )
    fid, created = store.add_finding(f)
    assert created is True
    got = store.get_finding(fid)
    assert got.title == "t"
    assert got.severity is Severity.HIGH
    assert got.status is FindingStatus.CONFIRMED
    assert got.affected_versions == "1.0.0 - 2.0.0"
    assert len(got.evidence) == 1
    assert got.evidence[0].kind == "request"


def test_add_is_idempotent_on_title_and_target(store):
    fid1, created1 = store.add_finding(_finding())
    fid2, created2 = store.add_finding(_finding())
    assert created1 is True
    assert created2 is False
    assert fid1 == fid2


def test_status_transition_is_recorded(store):
    fid, _ = store.add_finding(_finding())
    store.set_status(fid, FindingStatus.REJECTED.value, RejectReason.ALREADY_FIXED.value)
    got = store.get_finding(fid)
    assert got.status is FindingStatus.REJECTED
    assert got.reject_reason is RejectReason.ALREADY_FIXED


def test_precision_counts_only_judged_findings(store):
    store.add_finding(_finding("a", status=FindingStatus.CONFIRMED))
    store.add_finding(_finding("b", status=FindingStatus.CONFIRMED))
    store.add_finding(_finding("c", status=FindingStatus.REJECTED))
    store.add_finding(_finding("d", status=FindingStatus.CANDIDATE))
    p = store.precision()
    assert p["confirmed"] == 2
    assert p["rejected"] == 1
    assert p["candidates"] == 1
    assert p["judged"] == 3
    assert p["precision"] == pytest.approx(0.6667, abs=1e-3)


def test_precision_is_zero_when_nothing_judged(store):
    store.add_finding(_finding(status=FindingStatus.CANDIDATE))
    assert store.precision()["precision"] == 0.0


def test_refusals_are_stored_not_dropped(store):
    store.record_refusal("demo", "evil.net", "not listed in scope")
    store.record_refusal("demo", "example.com", "excluded by '*.example.com'")
    rows = store.refusals("demo")
    assert len(rows) == 2
    assert {r["target"] for r in rows} == {"evil.net", "example.com"}
    assert store.counts()["refusals"] == 2


def test_iter_findings_filters_by_status(store):
    store.add_finding(_finding("a", status=FindingStatus.CONFIRMED))
    store.add_finding(_finding("b", status=FindingStatus.CANDIDATE))
    got = list(store.iter_findings(status=FindingStatus.CONFIRMED.value))
    assert [f.title for f in got] == ["a"]


def test_legacy_import_maps_columns_and_is_idempotent(tmp_path):
    legacy = tmp_path / "h1ops.db"
    conn = sqlite3.connect(legacy)
    conn.executescript(
        """
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            handle TEXT, fingerprint TEXT, title TEXT, asset TEXT,
            vuln_class TEXT, severity TEXT, cvss_vector TEXT, cvss_score REAL,
            impact TEXT, detail TEXT, evidence TEXT, status TEXT
        );
        """
    )
    conn.execute(
        "INSERT INTO findings (title, asset, vuln_class, severity, status, detail) "
        "VALUES (?,?,?,?,?,?)",
        ("etcd alarm nil deref", "etcd-io/etcd", "null_deref", "high", "confirmed", "SIGSEGV"),
    )
    conn.execute(
        "INSERT INTO findings (title, asset, vuln_class, severity, status, detail) "
        "VALUES (?,?,?,?,?,?)",
        ("already fixed thing", "x/y", "bug", "low", "rejected", "n/a"),
    )
    conn.commit()
    conn.close()

    s = SqliteHuntStore(tmp_path / "hunt.db")
    stats = s.import_legacy(legacy)
    assert stats["read"] == 2
    assert stats["imported"] == 2
    assert s.counts()["total"] == 2

    again = s.import_legacy(legacy)
    assert again["imported"] == 0
    assert again["skipped"] == 2
    assert s.counts()["total"] == 2

    # Legacy rows land as JOURNAL by default: the old table is a work journal,
    # so nothing in it is auto-promoted. Only explicit verdicts survive.
    journal = list(s.iter_findings(status="journal"))
    assert len(journal) == 1
    assert journal[0].title == "etcd alarm nil deref"
    assert journal[0].severity is Severity.HIGH
    assert journal[0].evidence[0].kind == "legacy"
    assert "legacy_status=" in journal[0].evidence[0].note

    rejected = list(s.iter_findings(status="rejected"))
    assert len(rejected) == 1
    assert rejected[0].title == "already fixed thing"
    s.close()


def test_legacy_import_reports_missing_file(tmp_path):
    s = SqliteHuntStore(tmp_path / "hunt.db")
    stats = s.import_legacy(tmp_path / "nope.db")
    assert stats["missing"] == 1
    s.close()

def test_curate_promotes_reviewed_entries_to_confirmed(store):
    stats = store.curate(
        [
            {
                "title": "etcd nil deref",
                "target": "etcd-io/etcd",
                "severity": "high",
                "pattern": "null_unchecked",
                "affected_versions": "v3.5.0 - 3.7.3",
                "version_evidence": "bc4adb8b5",
                "evidence": "SIGSEGV measured",
            }
        ]
    )
    assert stats["curated"] == 1
    got = list(store.iter_findings(status="confirmed"))
    assert got[0].title == "etcd nil deref"
    assert got[0].affected_versions == "v3.5.0 - 3.7.3"
    assert got[0].evidence[0].kind == "curated"


def test_curate_rejects_entries_without_a_target(store):
    stats = store.curate([{"title": "no target", "severity": "high"}])
    assert stats["invalid"] == 1
    assert store.counts()["total"] == 0


def test_curate_is_idempotent_and_updates_in_place(store):
    entry = {"title": "t", "target": "x/y", "severity": "low"}
    assert store.curate([entry])["curated"] == 1
    entry["severity"] = "critical"
    assert store.curate([entry])["already"] == 1
    got = list(store.iter_findings(status="confirmed"))
    assert len(got) == 1
    assert got[0].severity is Severity.CRITICAL


def test_journal_rows_never_enter_the_precision_denominator(store):
    store.add_finding(_finding("note", status=FindingStatus.JOURNAL, severity=Severity.HIGH))
    store.add_finding(_finding("hit", status=FindingStatus.CONFIRMED))
    store.add_finding(_finding("miss", status=FindingStatus.REJECTED))
    p = store.precision()
    assert p["journal"] == 1
    assert p["judged"] == 2
    assert p["precision"] == pytest.approx(0.5)


def test_precision_can_be_scoped_to_one_origin(store):
    legacy = _finding("old", target="a")
    legacy.evidence = [Evidence(kind="legacy", note="imported")]
    legacy.status = FindingStatus.REJECTED
    store.add_finding(legacy)

    curated = _finding("new", target="b")
    curated.evidence = [Evidence(kind="curated", note="reviewed")]
    curated.status = FindingStatus.CONFIRMED
    store.add_finding(curated)

    assert store.precision(origin="legacy")["judged"] == 1
    assert store.precision(origin="legacy")["precision"] == 0.0
    assert store.precision(origin="curated")["precision"] == 1.0
    assert store.precision()["judged"] == 2