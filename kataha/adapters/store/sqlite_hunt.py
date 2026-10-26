"""SQLite adapter for hunt state (`state/hunt.db`).

Authoritative and not rebuildable, unlike the advisory corpus. Two design notes:

* **Legacy import.** The project already accumulated findings in `h1ops.db`.
  They are the evidence trail for everything found so far, so the adapter can
  copy them in rather than starting the record at zero.
* **Refusals are rows.** A scope refusal is stored, not logged and dropped. A
  hunt that refuses everything and a hunt with nothing to do must not look the
  same in the data.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Iterator

from kataha.core.models import Evidence, Finding, FindingStatus, RejectReason, Severity

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    title          TEXT NOT NULL,
    target         TEXT NOT NULL,
    vuln_class     TEXT,
    severity       TEXT,
    status         TEXT,
    pattern        TEXT,
    summary        TEXT,
    detail         TEXT,
    impact         TEXT,
    affected_versions TEXT,
    version_evidence  TEXT,
    reject_reason  TEXT,
    evidence       TEXT,
    created_at     REAL NOT NULL,
    UNIQUE(title, target)
);
CREATE INDEX IF NOT EXISTS idx_f_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_f_sev ON findings(severity);

CREATE TABLE IF NOT EXISTS candidates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT NOT NULL,
    url         TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT,
    strength    TEXT,
    confirmed   INTEGER,
    reason      TEXT,
    handle      TEXT,
    seen_at     REAL NOT NULL,
    UNIQUE(pattern, url, title)
);
CREATE INDEX IF NOT EXISTS idx_c_pattern ON candidates(pattern);

CREATE TABLE IF NOT EXISTS refusals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    handle      TEXT,
    target      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    seen_at     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_r_handle ON refusals(handle);
"""

# Maps the legacy h1ops.db columns onto the new model. Kept explicit rather than
# positional so a schema change upstream fails loudly instead of silently
# shifting a column into the wrong field.
_LEGACY_MAP = {
    "title": "title",
    "asset": "target",
    "vuln_class": "vuln_class",
    "severity": "severity",
    "status": "status",
    "detail": "detail",
    "impact": "impact",
}


class SqliteHuntStore:
    """HuntStore over SQLite."""

    def __init__(self, path: str | Path = "state/hunt.db") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- findings ----------------------------------------------------------

    def add_finding(self, finding: Finding) -> tuple[int, bool]:
        cur = self.conn.execute(
            """
            INSERT OR IGNORE INTO findings
                (title, target, vuln_class, severity, status, pattern, summary,
                 detail, impact, affected_versions, version_evidence,
                 reject_reason, evidence, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                finding.title,
                finding.target,
                finding.vuln_class,
                finding.severity.value,
                finding.status.value,
                finding.pattern,
                finding.summary,
                finding.detail,
                finding.impact,
                finding.affected_versions,
                finding.version_evidence,
                finding.reject_reason.value if finding.reject_reason else None,
                json.dumps([e.__dict__ for e in finding.evidence]),
                finding.created_at,
            ),
        )
        created = cur.rowcount > 0
        fid = cur.lastrowid if created else self.conn.execute(
            "SELECT id FROM findings WHERE title=? AND target=?",
            (finding.title, finding.target),
        ).fetchone()[0]
        self.conn.commit()
        return int(fid), created

    def get_finding(self, finding_id: int) -> Finding | None:
        row = self.conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return _to_finding(row) if row else None

    def iter_findings(
        self, status: str | None = None, limit: int | None = None
    ) -> Iterator[Finding]:
        sql = "SELECT * FROM findings"
        args: tuple = ()
        if status:
            sql += " WHERE status=?"
            args += (status,)
        sql += " ORDER BY severity DESC, id ASC"
        if limit:
            sql += " LIMIT ?"
            args += (int(limit),)
        for row in self.conn.execute(sql, args):
            yield _to_finding(row)

    def set_status(self, finding_id: int, status: str, reason: str | None = None) -> None:
        self.conn.execute(
            "UPDATE findings SET status=?, reject_reason=? WHERE id=?",
            (status, reason, finding_id),
        )
        self.conn.commit()

    def counts(self) -> dict[str, int]:
        out = {
            r["status"]: r["n"]
            for r in self.conn.execute(
                "SELECT status, COUNT(*) AS n FROM findings GROUP BY status"
            )
        }
        out["total"] = self.conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        out["refusals"] = self.conn.execute("SELECT COUNT(*) FROM refusals").fetchone()[0]
        # Candidates are recorded three ways and the label alone was hiding two of
        # them: the table held seven rows while counts() said one, because a row
        # with confirmed=0 is neither "candidate" nor "confirmed". The same absent
        # distinction this project keeps catching, this time in its own ledger.
        rows = self.conn.execute(
            "SELECT confirmed, COUNT(*) AS n FROM candidates GROUP BY confirmed"
        ).fetchall()
        for row in rows:
            value = row["confirmed"]
            if value is None:
                out["candidate_unverified"] = row["n"]
            elif int(value) == 1:
                out["candidate_confirmed"] = row["n"]
            else:
                out["candidate_dismissed"] = row["n"]
        out["candidates_total"] = self.conn.execute(
            "SELECT COUNT(*) FROM candidates"
        ).fetchone()[0]
        return out

    def precision(self, origin: str | None = None) -> dict[str, float | int]:
        """How much of what we looked at survived scrutiny.

        Reported rather than asserted: a rising candidate count with a flat
        confirmed count is the signature of a hunt drifting, and that should be
        visible in one number.
        """
        # Journal rows are excluded on purpose: a work note is neither a hit
        # nor a miss, and counting it either way corrupts the ratio.
        #
        # `origin` narrows the denominator further. Rows inherited from the
        # legacy journal carry verdicts made by an earlier, different process,
        # so mixing them with current hunts produces a number that describes
        # neither. Filter with origin="curated" or origin="hunt" to measure one
        # process at a time.
        where = ""
        args: tuple = ()
        if origin:
            where = " WHERE json_extract(evidence, '$[0].kind') = ?"
            args = (origin,)
        rows = self.conn.execute(
            "SELECT status, COUNT(*) AS n FROM findings" + where + " GROUP BY status",
            args,
        )
        c = {r["status"]: r["n"] for r in rows}
        confirmed = c.get(FindingStatus.CONFIRMED.value, 0) + c.get(
            FindingStatus.REPORTED.value, 0
        )
        rejected = c.get(FindingStatus.REJECTED.value, 0)
        candidates = c.get(FindingStatus.CANDIDATE.value, 0)
        journal = c.get(FindingStatus.JOURNAL.value, 0)
        judged = confirmed + rejected
        return {
            "origin": origin or "all",
            "confirmed": confirmed,
            "rejected": rejected,
            "candidates": candidates,
            "journal": journal,
            "judged": judged,
            "precision": round(confirmed / judged, 4) if judged else 0.0,
        }

    # -- curation ----------------------------------------------------------

    def curate(self, entries: list[dict]) -> dict[str, int]:
        """Promote reviewed entries to CONFIRMED findings.

        The input is a hand-checked list, not a heuristic: each entry names the
        defect, the target, the severity, and the unaffected evidence that backs
        it. Anything not on the list stays JOURNAL. That asymmetry is the point --
        a finding should be a claim someone stood behind.
        """
        stats = {"curated": 0, "already": 0, "invalid": 0}
        for entry in entries:
            title = (entry.get("title") or "").strip()
            target = (entry.get("target") or "").strip()
            if not title or not target:
                stats["invalid"] += 1
                continue
            finding = Finding(
                title=title[:400],
                target=target,
                vuln_class=(entry.get("vuln_class") or "").strip(),
                severity=Severity.parse(entry.get("severity")),
                status=FindingStatus.CONFIRMED,
                pattern=entry.get("pattern"),
                summary=(entry.get("summary") or "").strip(),
                impact=(entry.get("impact") or "").strip(),
                affected_versions=(entry.get("affected_versions") or "").strip(),
                version_evidence=(entry.get("version_evidence") or "").strip(),
                evidence=[
                    Evidence(kind="curated", note=(entry.get("evidence") or "").strip())
                ],
            )
            fid, created = self.add_finding(finding)
            if created:
                stats["curated"] += 1
            else:
                self.conn.execute(
                    "UPDATE findings SET status=?, severity=?, pattern=?, "
                    "affected_versions=?, version_evidence=? WHERE id=?",
                    (
                        FindingStatus.CONFIRMED.value,
                        finding.severity.value,
                        finding.pattern,
                        finding.affected_versions,
                        finding.version_evidence,
                        fid,
                    ),
                )
                stats["already"] += 1
        self.conn.commit()
        return stats

    # -- refusals ----------------------------------------------------------

    def record_refusal(self, handle: str, target: str, reason: str) -> None:
        self.conn.execute(
            "INSERT INTO refusals (handle, target, reason, seen_at) VALUES (?,?,?,?)",
            (handle, target, reason, time.time()),
        )

    def refusals(self, handle: str | None = None, limit: int = 50) -> list[dict]:
        sql = "SELECT * FROM refusals"
        args: tuple = ()
        if handle:
            sql += " WHERE handle=?"
            args += (handle,)
        sql += " ORDER BY id DESC LIMIT ?"
        args += (int(limit),)
        return [dict(r) for r in self.conn.execute(sql, args)]

    # -- legacy import -----------------------------------------------------

    def import_legacy(self, legacy_path: str | Path) -> dict[str, int]:
        """Copy findings from an `h1ops.db`-style database.

        Idempotent: the (title, target) unique constraint means a second run adds
        nothing. Legacy rows keep their original status so the historical record
        is not rewritten by the migration.
        """
        stats = {"read": 0, "imported": 0, "skipped": 0, "missing": 0}
        src = Path(legacy_path)
        if not src.exists():
            stats["missing"] = 1
            return stats
        conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        if not cols:
            conn.close()
            stats["missing"] = 1
            return stats
        wanted = {k: v for k, v in _LEGACY_MAP.items() if k in cols}
        select = ", ".join(wanted) + ", id"
        for row in conn.execute(f"SELECT {select} FROM findings"):
            stats["read"] += 1
            title = (row["title"] or "").strip() if "title" in row.keys() else ""
            target = (row["asset"] or "").strip() if "asset" in row.keys() else ""
            if not title:
                stats["skipped"] += 1
                continue
            raw_status = row["status"] if "status" in row.keys() else ""
            severity = Severity.parse(
                row["severity"] if "severity" in row.keys() else "info"
            )
            status = _legacy_status(raw_status)
            finding = Finding(
                title=title[:400],
                target=target or "(unspecified)",
                vuln_class=(row["vuln_class"] or "") if "vuln_class" in row.keys() else "",
                severity=severity,
                status=status,
                detail=(row["detail"] or "") if "detail" in row.keys() else "",
                impact=(row["impact"] or "") if "impact" in row.keys() else "",
                evidence=[
                    Evidence(
                        kind="legacy",
                        note=(f"imported from {src.name} id={row['id']} "
                              f"legacy_status={raw_status!r}"),
                    )
                ],
            )
            _, created = self.add_finding(finding)
            stats["imported" if created else "skipped"] += 1
        conn.close()
        return stats

    # -- candidates --------------------------------------------------------

    def record_candidate(
        self,
        pattern: str,
        url: str,
        title: str,
        severity: str = "info",
        strength: str = "",
        confirmed: bool | None = None,
        reason: str = "",
        handle: str = "",
    ) -> None:
        """Store a candidate and, when known, what verification decided.

        Candidates are recorded because a precision that only sees confirmed
        findings is not a measurement. The denominator has to include the ones
        that were thrown away, or the ratio can only go up."""
        self.conn.execute(
            """
            INSERT INTO candidates
                (pattern, url, title, severity, strength, confirmed, reason, handle, seen_at)
            VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(pattern, url, title) DO UPDATE SET
                strength=excluded.strength,
                confirmed=excluded.confirmed,
                reason=excluded.reason
            """,
            (
                pattern, url, title, severity, strength,
                None if confirmed is None else int(confirmed),
                reason, handle, time.time(),
            ),
        )
        self.conn.commit()

    def funnel(self) -> dict[str, object]:
        """Candidates per pattern, split by what verification said.

        This is the number that measures the tool rather than the target: how many
        candidates a rule produced, and how many survived an independent check.
        """
        rows = self.conn.execute(
            """
            SELECT pattern,
                   COUNT(*) AS produced,
                   SUM(CASE WHEN confirmed = 1 THEN 1 ELSE 0 END) AS confirmed,
                   SUM(CASE WHEN confirmed = 0 THEN 1 ELSE 0 END) AS rejected,
                   SUM(CASE WHEN confirmed IS NULL THEN 1 ELSE 0 END) AS unverified,
                   SUM(CASE WHEN strength = 'independent' THEN 1 ELSE 0 END) AS independent
            FROM candidates GROUP BY pattern ORDER BY produced DESC
            """
        )
        by_pattern = {r["pattern"]: dict(r) for r in rows}
        total = self.conn.execute("SELECT COUNT(*) FROM candidates").fetchone()[0]
        judged = self.conn.execute(
            "SELECT COUNT(*) FROM candidates WHERE confirmed IS NOT NULL"
        ).fetchone()[0]
        confirmed = self.conn.execute(
            "SELECT COUNT(*) FROM candidates WHERE confirmed = 1"
        ).fetchone()[0]
        return {
            "candidates": total,
            "judged": judged,
            "confirmed": confirmed,
            "by_pattern": by_pattern,
            "candidate_precision": round(confirmed / judged, 4) if judged else 0.0,
        }

    def close(self) -> None:
        self.conn.commit()
        self.conn.close()

    def __enter__(self) -> "SqliteHuntStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


_JOURNAL_MARKERS = (
    "ラウンド",
    "round ",
    "完了",
    "精度を",
    "実装し",
    "を実測",
    "アドバイザリを作成",
    "アドバイザリ完成",
    "recorded",
)

_JOURNAL_ID = __import__("re").compile(r"^T\d+[:：]")


def is_journal(title: str) -> bool:
    """Whether a legacy row records an activity rather than a defect.

    The legacy table was a work journal: an entry for "round 42: measured X"
    sat in the same table as "XStream: end-to-end RCE". Importing both as
    findings makes precision uncomputable and buries the real results among
    bookkeeping. Journal rows are kept -- the trail matters -- but they are
    labelled so they never enter a precision denominator.
    """
    t = (title or "").strip()
    if _JOURNAL_ID.match(t):
        return True
    return any(marker in t for marker in _JOURNAL_MARKERS)


def _legacy_status(raw: str | None) -> FindingStatus:
    """Map a legacy verdict onto the current model, defaulting to journal.

    Earlier attempts tried to infer "was this a real finding?" from severity and
    title wording. That does not converge: the legacy table is a work journal, so
    "rate limit was misconfigured" and "XStream: end-to-end RCE" sit side by side
    with identical fields. Any automatic promotion is therefore either noise or
    it buries the RCE.

    So the import makes no judgement. Rows where the legacy record states an
    explicit verdict keep it; everything else lands as JOURNAL, which is what it
    is. Promotion happens only through :meth:`curate`, driven by a reviewed list
    under version control -- see data/curated.json.
    """
    v = (raw or "").strip().lower()
    if v in ("reported", "submitted", "closed"):
        return FindingStatus.REPORTED
    if v in ("rejected", "invalid", "duplicate", "informative", "out_of_scope"):
        return FindingStatus.REJECTED
    return FindingStatus.JOURNAL

def _to_finding(row: sqlite3.Row) -> Finding:
    try:
        evidence = [
            Evidence(**e) if isinstance(e, dict) else Evidence(kind=str(e))
            for e in json.loads(row["evidence"] or "[]")
        ]
    except (json.JSONDecodeError, TypeError):
        evidence = []
    reason = row["reject_reason"]
    return Finding(
        id=row["id"],
        title=row["title"],
        target=row["target"],
        vuln_class=row["vuln_class"] or "",
        severity=Severity.parse(row["severity"]),
        status=FindingStatus(row["status"]) if row["status"] else FindingStatus.CANDIDATE,
        pattern=row["pattern"],
        summary=row["summary"] or "",
        detail=row["detail"] or "",
        impact=row["impact"] or "",
        affected_versions=row["affected_versions"] or "",
        version_evidence=row["version_evidence"] or "",
        reject_reason=RejectReason(reason) if reason else None,
        evidence=evidence,
        created_at=row["created_at"],
    )