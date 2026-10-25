"""Persistent, append-only record of everything the scanner observes.

Design rules
------------
* Every observation is written once and never rewritten. Re-analysis reads.
* SQLite in WAL mode so a long scan and a query can coexist.
* Three tables carry the weight: observations (raw), signals (derived
  candidates), and strategies (what the evolover decided to try next).
* Everything is addressable: a signal points back at the exact observations
  that produced it, so a finding can always be re-proved from the log.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS observations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    run_id       TEXT NOT NULL,
    handle       TEXT,
    host         TEXT,
    url          TEXT NOT NULL,
    method       TEXT NOT NULL,
    depth        INTEGER NOT NULL DEFAULT 0,
    probe        TEXT,
    payload      TEXT,
    status       INTEGER,
    length       INTEGER,
    ctype        TEXT,
    elapsed_ms   REAL,
    headers      TEXT,
    body_head    TEXT,
    body_hash    TEXT,
    error        TEXT,
    meta         TEXT
);
CREATE INDEX IF NOT EXISTS idx_obs_url   ON observations(url);
CREATE INDEX IF NOT EXISTS idx_obs_run   ON observations(run_id);
CREATE INDEX IF NOT EXISTS idx_obs_host  ON observations(host);
CREATE INDEX IF NOT EXISTS idx_obs_probe ON observations(probe);

CREATE TABLE IF NOT EXISTS signals (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    run_id       TEXT NOT NULL,
    handle       TEXT,
    host         TEXT,
    url          TEXT,
    kind         TEXT NOT NULL,
    confidence   REAL NOT NULL DEFAULT 0.0,
    detail       TEXT,
    evidence     TEXT,
    baseline_id  INTEGER,
    observed_id  INTEGER,
    state        TEXT NOT NULL DEFAULT 'candidate',
    note         TEXT
);
CREATE INDEX IF NOT EXISTS idx_sig_kind  ON signals(kind);
CREATE INDEX IF NOT EXISTS idx_sig_state ON signals(state);
CREATE INDEX IF NOT EXISTS idx_sig_run   ON signals(run_id);

CREATE TABLE IF NOT EXISTS strategies (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    version      INTEGER NOT NULL,
    name         TEXT NOT NULL,
    config       TEXT NOT NULL,
    reason       TEXT,
    score        REAL,
    active       INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS runs (
    run_id       TEXT PRIMARY KEY,
    ts           REAL NOT NULL,
    finished     REAL,
    scope        TEXT,
    depth        INTEGER,
    strategy     TEXT,
    hosts        INTEGER DEFAULT 0,
    probes       INTEGER DEFAULT 0,
    signals      INTEGER DEFAULT 0,
    notes        TEXT
);

CREATE TABLE IF NOT EXISTS findings_v2 (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    handle       TEXT,
    host         TEXT,
    kind         TEXT NOT NULL,
    severity     TEXT,
    confidence   REAL,
    title        TEXT,
    detail       TEXT,
    evidence     TEXT,
    signal_ids   TEXT,
    state        TEXT DEFAULT 'new',
    dedupe_key   TEXT UNIQUE
);
"""


def _headers_json(headers: dict | None) -> str:
    """Serialise headers without ever producing invalid JSON.

    Truncating the serialised text used to break parsing, which made every
    header look changed. Values are capped individually instead.
    """
    safe = {}
    for k, v in (headers or {}).items():
        safe[str(k)[:80]] = str(v)[:600]
    return json.dumps(safe, ensure_ascii=False)


@dataclass
class Observation:
    run_id: str
    url: str
    method: str = "GET"
    handle: str = ""
    host: str = ""
    depth: int = 0
    probe: str = ""
    payload: str = ""
    status: int = 0
    length: int = 0
    ctype: str = ""
    elapsed_ms: float = 0.0
    headers: dict | None = None
    body_head: str = ""
    body_hash: str = ""
    error: str = ""
    meta: dict | None = None
    id: int = 0
    ts: float = 0.0


class ScanLog:
    """Append-only observation store with query helpers."""

    def __init__(self, path: str | Path = "runs/scandata.sqlite3") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30.0, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout = 30000")
        try:
            self.conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError:
            pass
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ---------------------------------------------------------------- runs

    def start_run(self, run_id: str, *, scope: str = "", depth: int = 0, strategy: str = "") -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO runs (run_id, ts, scope, depth, strategy) VALUES (?,?,?,?,?)",
            (run_id, time.time(), scope, depth, strategy),
        )
        self.conn.commit()

    def finish_run(self, run_id: str, *, hosts: int = 0, probes: int = 0, signals: int = 0, notes: str = "") -> None:
        self.conn.execute(
            "UPDATE runs SET finished=?, hosts=?, probes=?, signals=?, notes=? WHERE run_id=?",
            (time.time(), hosts, probes, signals, notes, run_id),
        )
        self.conn.commit()

    # ---------------------------------------------------------- observations

    def record(self, obs: Observation) -> int:
        cur = self.conn.execute(
            """INSERT INTO observations
               (ts, run_id, handle, host, url, method, depth, probe, payload, status,
                length, ctype, elapsed_ms, headers, body_head, body_hash, error, meta)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                time.time(), obs.run_id, obs.handle, obs.host, obs.url, obs.method,
                obs.depth, obs.probe, obs.payload, obs.status, obs.length, obs.ctype,
                obs.elapsed_ms,
                _headers_json(obs.headers),
                (obs.body_head or "")[:2000],
                obs.body_hash, obs.error,
                json.dumps(obs.meta or {}, ensure_ascii=False)[:4000],
            ),
        )
        # Commit per observation: a crash mid-scan must not lose what we saw.
        # WAL keeps this cheap.
        self.conn.commit()
        return int(cur.lastrowid or 0)

    def record_many(self, rows: Iterable[Observation]) -> int:
        n = 0
        for obs in rows:
            self.record(obs)
            n += 1
        self.conn.commit()
        return n

    def baseline_for(self, url: str, method: str = "GET", *, run_id: str | None = None) -> sqlite3.Row | None:
        sql = ("SELECT * FROM observations WHERE url=? AND method=? AND probe='baseline'"
               + (" AND run_id=?" if run_id else "") + " ORDER BY id DESC LIMIT 1")
        args = (url, method, run_id) if run_id else (url, method)
        return self.conn.execute(sql, args).fetchone()

    def observations_for(self, url: str, *, limit: int = 200) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            "SELECT * FROM observations WHERE url=? ORDER BY id LIMIT ?", (url, limit)))

    # -------------------------------------------------------------- signals

    def add_signal(self, *, run_id: str, kind: str, url: str, handle: str = "", host: str = "",
                   confidence: float = 0.0, detail: str = "", evidence: str = "",
                   baseline_id: int = 0, observed_id: int = 0, state: str = "candidate",
                   note: str = "") -> int:
        cur = self.conn.execute(
            """INSERT INTO signals
               (ts, run_id, handle, host, url, kind, confidence, detail, evidence,
                baseline_id, observed_id, state, note)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (time.time(), run_id, handle, host, url, kind, confidence, detail[:2000],
             evidence[:4000], baseline_id, observed_id, state, note[:1000]),
        )
        self.conn.commit()
        return int(cur.lastrowid or 0)

    def signals(self, *, kind: str | None = None, state: str | None = None,
                min_confidence: float = 0.0, handle: str | None = None,
                limit: int = 500) -> list[sqlite3.Row]:
        sql = "SELECT * FROM signals WHERE confidence >= ?"
        args: list[Any] = [min_confidence]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        if state:
            sql += " AND state = ?"
            args.append(state)
        if handle:
            sql += " AND handle = ?"
            args.append(handle)
        sql += " ORDER BY confidence DESC, id DESC LIMIT ?"
        args.append(limit)
        return list(self.conn.execute(sql, args))

    # ----------------------------------------------------------- strategies

    def active_strategy(self) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM strategies WHERE active=1 ORDER BY version DESC LIMIT 1").fetchone()
        if not row:
            return None
        d = dict(row)
        d["config"] = json.loads(d["config"])
        return d

    def save_strategy(self, *, version: int, name: str, config: dict, reason: str = "",
                      score: float | None = None) -> int:
        self.conn.execute("UPDATE strategies SET active=0")
        cur = self.conn.execute(
            "INSERT INTO strategies (ts, version, name, config, reason, score, active) VALUES (?,?,?,?,?,?,1)",
            (time.time(), version, name, json.dumps(config, ensure_ascii=False), reason, score),
        )
        self.conn.commit()
        return int(cur.lastrowid or 0)

    # ------------------------------------------------------------- summary

    def summary(self) -> dict:
        def one(sql: str) -> Any:
            row = self.conn.execute(sql).fetchone()
            return row[0] if row else 0

        return {
            "observations": one("SELECT COUNT(*) FROM observations"),
            "signals": one("SELECT COUNT(*) FROM signals"),
            "runs": one("SELECT COUNT(*) FROM runs"),
            "hosts": one("SELECT COUNT(DISTINCT host) FROM observations"),
            "urls": one("SELECT COUNT(DISTINCT url) FROM observations"),
            "signals_by_kind": {
                r["kind"]: r["n"] for r in self.conn.execute(
                    "SELECT kind, COUNT(*) n FROM signals GROUP BY kind ORDER BY n DESC")
            },
        }
