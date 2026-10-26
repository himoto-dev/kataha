"""One ledger, with a column for where each row came from.

The project accumulated three stores that do not know about each other: 80 rows
written by hand into reports/findings.md, 214 rows in state/hunt.db, and 2,931
probe rows in state/probes.db. The same fact could be written three times in three
shapes, and no query could answer which one was current.

This module gives the observations one table. Three columns carry the honesty the
earlier stores lacked:

- source says who observed it: the old ledger, this engine, or a re-scan
- observed_at says when, so a stale row is visible as stale
- evidence holds the bytes that justified the row, so a claim can be re-checked

The old numeric ids are preserved in external_id. A report already sent to a
programme cites #54; that number must keep meaning the same row.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PATH = "state/ledger.db"

OBSERVATIONS_SQL = """
    CREATE TABLE IF NOT EXISTS observations (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        external_id   TEXT,
        program       TEXT,
        target        TEXT NOT NULL,
        vuln_class    TEXT,
        severity      TEXT,
        status        TEXT,
        title         TEXT NOT NULL,
        detail        TEXT,
        evidence      TEXT,
        source        TEXT NOT NULL,
        observed_at   REAL NOT NULL,
        verified_at   REAL,
        superseded_by INTEGER,
        UNIQUE(target, title, source)
    )
"""

INDEXES = [
    "CREATE INDEX IF NOT EXISTS observations_target ON observations(target)",
    "CREATE INDEX IF NOT EXISTS observations_source ON observations(source)",
    "CREATE INDEX IF NOT EXISTS observations_program ON observations(program)",
]

VERIFICATIONS_SQL = """
    CREATE TABLE IF NOT EXISTS verifications (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id INTEGER NOT NULL,
        checked_at     REAL NOT NULL,
        verdict        TEXT NOT NULL,
        detail         TEXT
    )
"""

# A verdict says what a later check found. The four states are the point: a
# re-scan that could not reach the host has confirmed nothing and refuted nothing.
VERDICTS = (
    "reproduced",
    "gone",
    "unreachable",
    "changed",
)


@dataclass
class Observation:
    target: str
    title: str
    source: str
    vuln_class: str = ""
    severity: str = ""
    status: str = "observed"
    program: str = ""
    detail: str = ""
    evidence: str = ""
    external_id: str = ""
    observed_at: float = field(default_factory=time.time)


class Ledger:
    def __init__(self, path: str = DEFAULT_PATH):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(OBSERVATIONS_SQL)
        self.conn.execute(VERIFICATIONS_SQL)
        for statement in INDEXES:
            self.conn.execute(statement)
        self.conn.commit()

    def record(self, observation: Observation) -> int:
        """Insert, or update the row already holding this claim."""
        self.conn.execute(
            "INSERT INTO observations "
            "(external_id, program, target, vuln_class, severity, status, "
            " title, detail, evidence, source, observed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(target, title, source) DO UPDATE SET "
            "  severity = excluded.severity, "
            "  detail = excluded.detail, "
            "  evidence = excluded.evidence",
            (observation.external_id, observation.program, observation.target,
             observation.vuln_class, observation.severity, observation.status,
             observation.title, observation.detail, observation.evidence,
             observation.source, observation.observed_at),
        )
        self.conn.commit()
        row = self.conn.execute(
            "SELECT id FROM observations WHERE target = ? AND title = ? AND source = ?",
            (observation.target, observation.title, observation.source),
        ).fetchone()
        return int(row[0])

    def verify(self, observation_id: int, verdict: str, detail: str = "") -> None:
        """Record what a later check found, without overwriting the claim."""
        if verdict not in VERDICTS:
            raise ValueError("unknown verdict: " + verdict)
        now = time.time()
        self.conn.execute(
            "INSERT INTO verifications (observation_id, checked_at, verdict, detail) "
            "VALUES (?, ?, ?, ?)",
            (observation_id, now, verdict, detail),
        )
        if verdict in ("reproduced", "gone", "changed"):
            self.conn.execute(
                "UPDATE observations SET verified_at = ? WHERE id = ?",
                (now, observation_id),
            )
        self.conn.commit()

    def rows(self, source: str | None = None, program: str | None = None):
        sql = "SELECT * FROM observations"
        where, args = [], []
        if source:
            where.append("source = ?")
            args.append(source)
        if program:
            where.append("program = ?")
            args.append(program)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id"
        return self.conn.execute(sql, args).fetchall()

    def counts(self) -> dict:
        """Three numbers that must never be collapsed into one."""
        total = self.conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        verified = self.conn.execute(
            "SELECT COUNT(*) FROM observations WHERE verified_at IS NOT NULL"
        ).fetchone()[0]
        by_source = {
            row[0]: row[1]
            for row in self.conn.execute(
                "SELECT source, COUNT(*) FROM observations GROUP BY source"
            ).fetchall()
        }
        verdicts = {
            row[0]: row[1]
            for row in self.conn.execute(
                "SELECT verdict, COUNT(*) FROM verifications GROUP BY verdict"
            ).fetchall()
        }
        return {
            "observations": total,
            "verified": verified,
            "unverified": total - verified,
            "by_source": by_source,
            "verdicts": verdicts,
        }

    def close(self) -> None:
        self.conn.close()
