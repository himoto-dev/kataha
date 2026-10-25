"""Local state: SQLite persistence for programs, scopes, findings, drafts, submissions."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
    handle      TEXT PRIMARY KEY,
    name        TEXT,
    state       TEXT,
    currency    TEXT,
    submission_state TEXT,
    raw         TEXT,
    synced_at   REAL
);

CREATE TABLE IF NOT EXISTS scopes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    handle        TEXT NOT NULL,
    scope_id      TEXT,
    asset_type    TEXT,
    asset_identifier TEXT,
    eligible_for_bounty INTEGER,
    eligible_for_submission INTEGER,
    max_severity  TEXT,
    instruction   TEXT,
    raw           TEXT,
    synced_at     REAL,
    UNIQUE(handle, scope_id, asset_identifier)
);

CREATE TABLE IF NOT EXISTS exclusions (
    handle        TEXT NOT NULL,
    asset_identifier TEXT NOT NULL,
    reason        TEXT,
    UNIQUE(handle, asset_identifier)
);

CREATE TABLE IF NOT EXISTS endpoints (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    handle        TEXT NOT NULL,
    url           TEXT NOT NULL,
    status_code   INTEGER,
    title         TEXT,
    tech          TEXT,
    first_seen    REAL,
    last_seen     REAL,
    UNIQUE(handle, url)
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    handle        TEXT NOT NULL,
    fingerprint   TEXT NOT NULL,
    title         TEXT NOT NULL,
    asset         TEXT,
    vuln_class    TEXT,
    severity      TEXT,
    cvss_vector   TEXT,
    cvss_score    REAL,
    impact        TEXT,
    detail        TEXT,
    evidence      TEXT,
    status        TEXT DEFAULT 'draft',
    created_at    REAL,
    updated_at    REAL,
    UNIQUE(handle, fingerprint)
);

CREATE TABLE IF NOT EXISTS drafts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    INTEGER NOT NULL,
    handle        TEXT NOT NULL,
    title         TEXT,
    body          TEXT,
    intent_id     TEXT,
    submitted_at  REAL,
    report_id     TEXT,
    state         TEXT DEFAULT 'local',
    UNIQUE(finding_id)
);

CREATE TABLE IF NOT EXISTS submissions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    handle        TEXT NOT NULL,
    intent_id     TEXT,
    report_id     TEXT,
    title         TEXT,
    severity      TEXT,
    created_at    REAL
);

CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    handle        TEXT NOT NULL,
    stage         TEXT NOT NULL,
    command       TEXT,
    started_at    REAL,
    finished_at   REAL,
    exit_code     INTEGER,
    output_dir    TEXT
);

CREATE INDEX IF NOT EXISTS idx_findings_handle ON findings(handle, status);
CREATE INDEX IF NOT EXISTS idx_endpoints_handle ON endpoints(handle);
"""


def fingerprint(handle: str, asset: str, vuln_class: str, parameter: str = "") -> str:
    """Stable identity for duplicate suppression across runs."""
    key = "|".join(
        part.strip().lower()
        for part in (handle, asset.split("?")[0].rstrip("/"), vuln_class, parameter)
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


class Store:
    def __init__(self, path: str | Path = "h1ops.db") -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout = 30000")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ---------------------------------------------------------------- programs

    def upsert_program(self, handle: str, attributes: dict[str, Any]) -> None:
        self.conn.execute(
            """INSERT INTO programs (handle, name, state, currency, submission_state, raw, synced_at)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(handle) DO UPDATE SET
                 name=excluded.name, state=excluded.state, currency=excluded.currency,
                 submission_state=excluded.submission_state, raw=excluded.raw, synced_at=excluded.synced_at""",
            (
                handle,
                attributes.get("name"),
                attributes.get("state"),
                attributes.get("currency"),
                attributes.get("submission_state"),
                json.dumps(attributes),
                time.time(),
            ),
        )
        self.conn.commit()

    def programs(self) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM programs ORDER BY handle"))

    # ------------------------------------------------------------------ scopes

    def replace_scopes(self, handle: str, rows: Iterable[dict[str, Any]]) -> int:
        self.conn.execute("DELETE FROM scopes WHERE handle = ?", (handle,))
        count = 0
        for row in rows:
            attrs = row.get("attributes", row)
            self.conn.execute(
                """INSERT OR REPLACE INTO scopes
                   (handle, scope_id, asset_type, asset_identifier, eligible_for_bounty,
                    eligible_for_submission, max_severity, instruction, raw, synced_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    handle,
                    str(row.get("id", "")),
                    attrs.get("asset_type"),
                    attrs.get("asset_identifier"),
                    1 if attrs.get("eligible_for_bounty") else 0,
                    0 if attrs.get("eligible_for_submission") is False else 1,
                    attrs.get("max_severity"),
                    attrs.get("instruction"),
                    json.dumps(row),
                    time.time(),
                ),
            )
            count += 1
        self.conn.commit()
        return count

    def scopes(self, handle: str, *, bounty_only: bool = False) -> list[sqlite3.Row]:
        sql = "SELECT * FROM scopes WHERE handle = ?"
        if bounty_only:
            sql += " AND eligible_for_bounty = 1"
        return list(self.conn.execute(sql + " ORDER BY asset_type, asset_identifier", (handle,)))

    def replace_exclusions(self, handle: str, rows: Iterable[dict[str, Any]]) -> int:
        """Store scope exclusions.

        The API returns some exclusion rows without an asset_identifier (they
        carry only free-text instructions). Those cannot be keyed, so they are
        kept under a synthetic marker rather than dropping the whole sync.
        """
        self.conn.execute("DELETE FROM exclusions WHERE handle = ?", (handle,))
        count = 0
        for index, row in enumerate(rows):
            attrs = row.get("attributes", row)
            ident = attrs.get("asset_identifier")
            if not ident:
                ident = attrs.get("instruction") or ("<unnamed-exclusion-%d>" % index)
            self.conn.execute(
                "INSERT OR REPLACE INTO exclusions (handle, asset_identifier, reason) VALUES (?,?,?)",
                (handle, str(ident)[:500], attrs.get("reason") or attrs.get("instruction")),
            )
            count += 1
        self.conn.commit()
        return count

    def exclusions(self, handle: str) -> list[str]:
        return [r["asset_identifier"] for r in self.conn.execute(
            "SELECT asset_identifier FROM exclusions WHERE handle = ?", (handle,))]

    # --------------------------------------------------------------- endpoints

    def upsert_endpoint(self, handle: str, url: str, status: int | None, title: str | None, tech: str | None) -> None:
        now = time.time()
        self.conn.execute(
            """INSERT INTO endpoints (handle, url, status_code, title, tech, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(handle, url) DO UPDATE SET
                 status_code=excluded.status_code, title=excluded.title,
                 tech = excluded.tech, last_seen=excluded.last_seen""",
            (handle, url, status, title, tech, now, now),
        )

    def commit(self) -> None:
        self.conn.commit()

    # ---------------------------------------------------------------- findings

    def add_finding(self, handle: str, title: str, asset: str, vuln_class: str, **kw: Any) -> tuple[int, bool]:
        fp = fingerprint(handle, asset, vuln_class, kw.get("parameter", ""))
        if kw.get("force"):
            import hashlib as _hashlib

            fp = fp + "-" + _hashlib.sha256(title.encode("utf-8")).hexdigest()[:8]
        now = time.time()
        cur = self.conn.execute(
            """INSERT OR IGNORE INTO findings
               (handle, fingerprint, title, asset, vuln_class, severity, cvss_vector, cvss_score,
                impact, detail, evidence, status, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                handle, fp, title, asset, vuln_class, kw.get("severity"), kw.get("cvss_vector"),
                kw.get("cvss_score"), kw.get("impact"), kw.get("detail"), kw.get("evidence"),
                kw.get("status", "draft"), now, now,
            ),
        )
        self.conn.commit()
        return cur.lastrowid or 0, cur.rowcount == 1

    def findings(self, handle: str | None = None, status: str | None = None) -> list[sqlite3.Row]:
        sql = "SELECT * FROM findings WHERE 1=1"
        args: list[Any] = []
        if handle:
            sql += " AND handle = ?"
            args.append(handle)
        if status:
            sql += " AND status = ?"
            args.append(status)
        return list(self.conn.execute(sql + " ORDER BY created_at DESC", args))

    def set_finding_status(self, finding_id: int, status: str) -> None:
        self.conn.execute("UPDATE findings SET status = ?, updated_at = ? WHERE id = ?", (status, time.time(), finding_id))
        self.conn.commit()

    # ------------------------------------------------------------------ drafts

    def save_draft(self, finding_id: int, handle: str, title: str, body: str) -> None:
        self.conn.execute(
            """INSERT INTO drafts (finding_id, handle, title, body)
               VALUES (?,?,?,?)
               ON CONFLICT(finding_id) DO UPDATE SET title=excluded.title, body=excluded.body""",
            (finding_id, handle, title, body),
        )
        self.conn.commit()

    def draft(self, finding_id: int) -> sqlite3.Row | None:
        row = self.conn.execute("SELECT * FROM drafts WHERE finding_id = ?", (finding_id,)).fetchone()
        return row

    def mark_submitted(self, finding_id: int, intent_id: str, report_id: str | None, severity: str) -> None:
        now = time.time()
        self.conn.execute(
            "UPDATE drafts SET intent_id = ?, submitted_at = ?, state = 'submitted', report_id = ? WHERE finding_id = ?",
            (intent_id, now, report_id, finding_id),
        )
        row = self.conn.execute("SELECT handle, title FROM drafts WHERE finding_id = ?", (finding_id,)).fetchone()
        if row:
            self.conn.execute(
                "INSERT INTO submissions (handle, intent_id, report_id, title, severity, created_at) VALUES (?,?,?,?,?,?)",
                (row["handle"], intent_id, report_id, row["title"], severity, now),
            )
        self.conn.execute("UPDATE findings SET status = 'submitted', updated_at = ? WHERE id = ?", (now, finding_id))
        self.conn.commit()

    def submissions_today(self, handle: str) -> int:
        start = time.time() - 86400
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM submissions WHERE handle = ? AND created_at >= ?", (handle, start)
        ).fetchone()
        return int(row["n"]) if row else 0

    # -------------------------------------------------------------------- runs

    def log_run(self, handle: str, stage: str, command: str, started: float, finished: float, code: int, out_dir: str) -> None:
        self.conn.execute(
            "INSERT INTO runs (handle, stage, command, started_at, finished_at, exit_code, output_dir) VALUES (?,?,?,?,?,?,?)",
            (handle, stage, command, started, finished, code, out_dir),
        )
        self.conn.commit()
