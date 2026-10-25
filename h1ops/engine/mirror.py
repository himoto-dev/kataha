"""Mirror operational findings into the scan database.

The detection platform writes observations, signals, runs and strategies to
runs/scandata.sqlite3, while the HackerOne side writes findings to h1ops.db.
Having the audit trail split across two files makes it impossible to answer
"what did the platform conclude, and from which observation" in one query, so
findings are mirrored here with the scan-side identifiers preserved.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCAN_DB = Path("runs/scandata.sqlite3")

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings_mirror (
    id              INTEGER PRIMARY KEY,
    source          TEXT NOT NULL,
    handle          TEXT,
    title           TEXT NOT NULL,
    asset           TEXT,
    vuln_class      TEXT,
    severity        TEXT,
    status          TEXT,
    detail          TEXT,
    mirrored_at     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_mirror_handle ON findings_mirror(handle);
CREATE INDEX IF NOT EXISTS idx_findings_mirror_sev ON findings_mirror(severity);
"""


def _ensure(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def mirror(source_db: str = "h1ops.db", scan_db: Path = SCAN_DB) -> dict:
    """Copy every finding from the operational DB into the scan DB."""
    if not Path(source_db).exists():
        return {"error": "source missing", "copied": 0}

    src = sqlite3.connect(source_db)
    src.row_factory = sqlite3.Row
    dst = sqlite3.connect(scan_db, timeout=30)
    dst.row_factory = sqlite3.Row
    _ensure(dst)

    rows = list(src.execute(
        "SELECT id, handle, title, asset, vuln_class, severity, status, detail FROM findings"))
    copied = 0
    import time
    now = time.time()
    for r in rows:
        exists = dst.execute(
            "SELECT 1 FROM findings_mirror WHERE id=? AND source=?", (r["id"], source_db)).fetchone()
        if exists:
            dst.execute(
                "UPDATE findings_mirror SET handle=?, title=?, asset=?, vuln_class=?, "
                "severity=?, status=?, detail=?, mirrored_at=? WHERE id=? AND source=?",
                (r["handle"], r["title"], r["asset"], r["vuln_class"], r["severity"],
                 r["status"], r["detail"], now, r["id"], source_db))
        else:
            dst.execute(
                "INSERT INTO findings_mirror (id, source, handle, title, asset, vuln_class, "
                "severity, status, detail, mirrored_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (r["id"], source_db, r["handle"], r["title"], r["asset"], r["vuln_class"],
                 r["severity"], r["status"], r["detail"], now))
            copied += 1
    dst.commit()

    total = dst.execute("SELECT COUNT(*) FROM findings_mirror").fetchone()[0]
    by_sev = {row["severity"]: row["n"] for row in dst.execute(
        "SELECT severity, COUNT(*) n FROM findings_mirror GROUP BY severity")}
    src.close()
    dst.close()
    return {"source_rows": len(rows), "newly_copied": copied,
            "total_mirrored": total, "by_severity": by_sev}


def verify(scan_db: Path = SCAN_DB) -> dict:
    """One query that answers what the platform concluded."""
    conn = sqlite3.connect(scan_db)
    conn.row_factory = sqlite3.Row
    _ensure(conn)
    out = {
        "findings": conn.execute("SELECT COUNT(*) FROM findings_mirror").fetchone()[0],
        "observations": conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
        "signals": conn.execute("SELECT COUNT(*) FROM signals").fetchone()[0],
        "signals_as_candidate": conn.execute(
            "SELECT COUNT(*) FROM signals WHERE state != 'telemetry'").fetchone()[0],
        "runs": conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
        "strategies": conn.execute("SELECT COUNT(*) FROM strategies").fetchone()[0],
        "by_severity": {r["severity"]: r["n"] for r in conn.execute(
            "SELECT severity, COUNT(*) n FROM findings_mirror GROUP BY severity")},
    }
    conn.close()
    return out
