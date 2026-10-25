"""SQLite adapter for the advisory corpus (`state/cve.db`).

Derived data only. Deleting the file costs a re-ingest; it must never hold hunt
state. Column layout is kept 1:1 with :class:`kataha.core.models.Advisory` so the
mapping is obvious and a schema change is a single place to edit.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Iterator

from kataha.core.models import Advisory, AnalogTarget, FixCommit, Severity

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
    ident        TEXT PRIMARY KEY,
    source       TEXT NOT NULL,
    summary      TEXT,
    cwes         TEXT,
    published    REAL,
    modified     REAL,
    cvss         REAL,
    severity     TEXT,
    products     TEXT,
    refs         TEXT,
    fix_commits  TEXT,
    fetched_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_adv_pub ON advisories(published);

CREATE TABLE IF NOT EXISTS patterns (
    ident        TEXT NOT NULL,
    pattern      TEXT NOT NULL,
    score        REAL NOT NULL,
    PRIMARY KEY (ident, pattern)
);
CREATE INDEX IF NOT EXISTS idx_pat_key ON patterns(pattern, score DESC);

CREATE TABLE IF NOT EXISTS analog_targets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern      TEXT NOT NULL,
    repo         TEXT NOT NULL,
    path         TEXT,
    hypothesis   TEXT NOT NULL,
    evidence     TEXT,
    source_cves  TEXT,
    score        REAL DEFAULT 0,
    status       TEXT DEFAULT 'open',
    created_at   REAL NOT NULL,
    UNIQUE(pattern, repo, path, hypothesis)
);
CREATE INDEX IF NOT EXISTS idx_at_repo ON analog_targets(repo, status);
CREATE INDEX IF NOT EXISTS idx_at_score ON analog_targets(score DESC);
"""


class SqliteCveStore:
    """:class:`kataha.ports.store.AdvisoryStore` over SQLite."""

    def __init__(self, path: str | Path = "state/cve.db") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- advisory ----------------------------------------------------------

    def upsert(self, adv: Advisory) -> None:
        """Store an advisory, merging products with whatever is already there.

        NVD and GHSA describe the same CVE differently: NVD lists affected CPEs,
        GHSA lists package ranges *and* the first patched version. Keyed on the
        CVE identifier they collide, and replacing wholesale meant the richer
        record was overwritten by the poorer one -- every first_patched value
        disappeared as soon as an NVD ingest touched the same identifier.
        """
        existing = self.conn.execute(
            "SELECT products, fix_commits, refs FROM advisories WHERE ident=?",
            (adv.ident,),
        ).fetchone()
        products = json.dumps(
            _merge_products(
                json.loads(existing["products"]) if existing else [],
                adv.products,
            )
        )
        fix_commits = json.dumps(
            _merge_by(
                json.loads(existing["fix_commits"]) if existing else [],
                [c.__dict__ for c in adv.fix_commits],
                key="url",
            )
        )
        refs = json.dumps(
            _merge_by(
                json.loads(existing["refs"]) if existing else [],
                adv.refs,
                key="url",
            )
        )
        self.conn.execute(
            """
            INSERT INTO advisories
                (ident, source, summary, cwes, published, modified, cvss,
                 severity, products, refs, fix_commits, fetched_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(ident) DO UPDATE SET
                source=excluded.source, summary=excluded.summary,
                cwes=excluded.cwes, published=excluded.published,
                modified=excluded.modified, cvss=excluded.cvss,
                severity=excluded.severity, products=excluded.products,
                refs=excluded.refs, fix_commits=excluded.fix_commits,
                fetched_at=excluded.fetched_at
            """,
            (
                adv.ident,
                adv.source,
                adv.summary,
                json.dumps(adv.cwes),
                adv.published,
                adv.modified,
                adv.cvss,
                adv.severity.value,
                products,
                refs,
                fix_commits,
                time.time(),
            ),
        )

    def set_patterns(self, ident: str, scored: list[tuple[str, float]]) -> None:
        self.conn.execute("DELETE FROM patterns WHERE ident=?", (ident,))
        self.conn.executemany(
            "INSERT OR REPLACE INTO patterns (ident, pattern, score) VALUES (?,?,?)",
            [(ident, k, float(s)) for k, s in scored],
        )

    def get(self, ident: str) -> Advisory | None:
        row = self.conn.execute("SELECT * FROM advisories WHERE ident=?", (ident,)).fetchone()
        if row is None:
            return None
        adv = _to_advisory(row)
        adv.patterns = self._patterns_for(adv.ident)
        return adv

    def iter_by_pattern(self, pattern: str, limit: int | None = None) -> Iterator[Advisory]:
        """Yield advisories tagged with `pattern`, each carrying its own scores.

        The scores must be attached here. Callers build hypotheses from
        `adv.patterns`, so a row without them looks unclassified and silently
        produces zero targets -- a failure mode that costs a whole round.
        """
        sql = (
            "SELECT a.* FROM advisories a JOIN patterns p ON p.ident=a.ident "
            "WHERE p.pattern=? ORDER BY p.score DESC, a.published DESC"
        )
        args: tuple = (pattern,)
        if limit:
            sql += " LIMIT ?"
            args += (int(limit),)
        for row in self.conn.execute(sql, args):
            adv = _to_advisory(row)
            adv.patterns = self._patterns_for(adv.ident)
            yield adv

    def iter_all(self, limit: int | None = None) -> Iterator[Advisory]:
        """Every advisory in the corpus, newest identifier first.

        Needed by range measurement, which walks the corpus rather than asking for
        one identifier at a time.
        """
        sql = "SELECT ident FROM advisories ORDER BY ident DESC"
        params: list[object] = []
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        rows = self.conn.execute(sql, params).fetchall()
        for row in rows:
            adv = self.get(row["ident"])
            if adv is not None:
                yield adv

    def _patterns_for(self, ident: str) -> list[tuple[str, float]]:
        """All pattern scores for one advisory.

        One query per advisory. Acceptable because callers iterate tens of rows,
        and it keeps the mapping in a single place shared with `get`.
        """
        return [
            (r["pattern"], float(r["score"]))
            for r in self.conn.execute(
                "SELECT pattern, score FROM patterns WHERE ident=? ORDER BY score DESC",
                (ident,),
            )
        ]

    def pattern_counts(self) -> dict[str, int]:
        return {
            r["pattern"]: r["n"]
            for r in self.conn.execute(
                "SELECT pattern, COUNT(*) AS n FROM patterns GROUP BY pattern ORDER BY n DESC"
            )
        }

    # -- analog targets ----------------------------------------------------

    def add_target(self, target: AnalogTarget) -> tuple[int, bool]:
        cur = self.conn.execute(
            """
            INSERT OR IGNORE INTO analog_targets
                (pattern, repo, path, hypothesis, evidence, source_cves, score, status, created_at)
            VALUES (?,?,?,?,?,?,?,?,?)
            """,
            (
                target.pattern,
                target.repo,
                target.path,
                target.hypothesis,
                target.evidence,
                json.dumps(target.source_cves),
                target.score,
                target.status,
                time.time(),
            ),
        )
        created = cur.rowcount > 0
        tid = cur.lastrowid if created else self.conn.execute(
            "SELECT id FROM analog_targets WHERE pattern=? AND repo=? "
            "AND ifnull(path,'')=ifnull(?,'') AND hypothesis=?",
            (target.pattern, target.repo, target.path, target.hypothesis),
        ).fetchone()[0]
        return int(tid), created

    def open_targets(self, repo: str | None = None, limit: int = 50) -> list[AnalogTarget]:
        sql = "SELECT * FROM analog_targets WHERE status='open'"
        args: tuple = ()
        if repo:
            sql += " AND repo=?"
            args += (repo,)
        sql += " ORDER BY score DESC, id ASC LIMIT ?"
        args += (int(limit),)
        return [_to_target(r) for r in self.conn.execute(sql, args)]

    def close(self) -> None:
        self.conn.commit()
        self.conn.close()

    def __enter__(self) -> "SqliteCveStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _to_advisory(row: sqlite3.Row) -> Advisory:
    def _load(key: str) -> list:
        try:
            return json.loads(row[key] or "[]")
        except (json.JSONDecodeError, TypeError):
            return []

    return Advisory(
        ident=row["ident"],
        source=row["source"],
        summary=row["summary"] or "",
        cwes=_load("cwes"),
        published=row["published"],
        modified=row["modified"],
        cvss=row["cvss"],
        severity=Severity.parse(row["severity"]),
        products=_load("products"),
        refs=_load("refs"),
        fix_commits=[
            FixCommit(
                repo=c.get("repo", ""),
                sha=c.get("sha", ""),
                url=c.get("url", ""),
                tagged=bool(c.get("tagged")),
            )
            for c in _load("fix_commits")
        ],
    )


def _to_target(row: sqlite3.Row) -> AnalogTarget:
    try:
        cves = json.loads(row["source_cves"] or "[]")
    except (json.JSONDecodeError, TypeError):
        cves = []
    return AnalogTarget(
        pattern=row["pattern"],
        repo=row["repo"],
        path=row["path"],
        hypothesis=row["hypothesis"],
        evidence=row["evidence"] or "",
        source_cves=cves,
        score=row["score"] or 0.0,
        status=row["status"],
        id=row["id"],
    )


def _merge_by(existing: list[dict], incoming: list[dict], key: str) -> list[dict]:
    """Union of two record lists, existing first, deduplicated on one field."""
    out: list[dict] = []
    seen: set[str] = set()
    for item in list(existing or []) + list(incoming or []):
        if not isinstance(item, dict):
            continue
        marker = str(item.get(key) or "")
        if marker and marker in seen:
            continue
        if marker:
            seen.add(marker)
        out.append(item)
    return out


def _merge_products(existing: list[dict], incoming: list[dict]) -> list[dict]:
    """Union of product rows, keeping the entry that carries a patched version.

    The same (ecosystem, package, range) can appear from both feeds. The one that
    answers "is there a fix" is the one to keep, regardless of arrival order.
    """
    out: list[dict] = []
    index: dict[tuple[str, str, str], int] = {}
    for item in list(existing or []) + list(incoming or []):
        if not isinstance(item, dict):
            continue
        key = (
            str(item.get("vendor") or ""),
            str(item.get("product") or ""),
            str(item.get("version") or ""),
        )
        if key not in index:
            index[key] = len(out)
            out.append(dict(item))
            continue
        slot = index[key]
        current = out[slot]
        richer = "first_patched" in item and "first_patched" not in current
        more_specific = bool(item.get("first_patched")) and not current.get("first_patched")
        if richer or more_specific:
            out[slot] = dict(item)
    return out
