"""Remember what has already been asked, so a sweep does not ask twice.

Seventy hosts cost 552 requests and twenty minutes, and the next sweep over the same
programme asks every one of them again. A probe answer for a given host and path is
stable for days: a .env that was absent yesterday is not there today, and the reverse
is the interesting event. Recording the answers turns repeat sweeps into a diff.

The table also makes the denominator honest. "We have looked at 1210 paths" is
checkable when the paths are rows, and a hit rate computed from rows cannot quietly
count the same host twice.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path


class SqliteProbeStore:
    def __init__(self, path: str = "state/probes.db") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS probes (
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                status INTEGER,
                bytes_read INTEGER NOT NULL DEFAULT 0,
                kind TEXT NOT NULL DEFAULT '',
                exists_flag INTEGER NOT NULL DEFAULT 0,
                snippet TEXT NOT NULL DEFAULT '',
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                platform TEXT NOT NULL DEFAULT '',
                programme TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (host, path)
            )
            """
        )
        # A host probed before provenance existed cannot be traced back to the
        # programme it came from. The columns are added in place so old rows stay
        # readable and are marked empty rather than guessed at.
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(probes)")}
        for name in ("platform", "programme"):
            if name not in columns:
                self.conn.execute(
                    "ALTER TABLE probes ADD COLUMN " + name + " TEXT NOT NULL DEFAULT ''"
                )
        self.conn.commit()
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cursors (
                platform TEXT NOT NULL PRIMARY KEY,
                offset_value INTEGER NOT NULL DEFAULT 0,
                updated_at REAL NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS refusals (
                host TEXT NOT NULL PRIMARY KEY,
                reason TEXT NOT NULL DEFAULT '',
                seen_at REAL NOT NULL
            )
            """
        )
        self.conn.commit()

    def cursor(self, platform: str) -> int:
        """How far through a platform's programme list the sweep has walked.

        Held here rather than passed on the command line because a cursor that only
        exists in a shell history stops advancing the first time somebody forgets
        it, and the sweep then reports no work to do while the rest of the platform
        goes unvisited.
        """
        row = self.conn.execute(
            "SELECT offset_value FROM cursors WHERE platform = ?", (platform,)
        ).fetchone()
        return int(row["offset_value"]) if row else 0

    def set_cursor(self, platform: str, offset: int) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO cursors (platform, offset_value, updated_at) "
            "VALUES (?, ?, ?)",
            (platform, int(offset), time.time()),
        )

    def record_refusal(self, host: str, reason: str = "") -> None:
        """A host left alone on purpose.

        "not looked at" and "not allowed to look" are different facts, and a
        denominator that merges them understates how much of the scope is simply
        closed to an automated engine. Nineteen of forty-two programmes in an
        earlier sample forbade automated requests outright.
        """
        self.conn.execute(
            "INSERT OR REPLACE INTO refusals (host, reason, seen_at) VALUES (?, ?, ?)",
            (host, reason[:200], time.time()),
        )

    def refused(self) -> set[str]:
        return {row["host"] for row in self.conn.execute("SELECT host FROM refusals")}

    def seen(self, host: str, path: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM probes WHERE host = ? AND path = ?", (host, path)
        ).fetchone()
        return row is not None

    def record(self, host: str, path: str, status, bytes_read: int, kind: str,
               exists: bool, snippet: str = "",
               platform: str = "", programme: str = "") -> None:
        """Record an answer, and whose host it was.

        Provenance is optional only because rows written before the column existed
        have none. A caller that knows the programme should always pass it: without
        it a host cannot be probed again, because there is no way to establish that
        probing it is authorised.
        """
        now = time.time()
        self.conn.execute(
            """
            INSERT INTO probes (host, path, status, bytes_read, kind, exists_flag,
                                snippet, first_seen, last_seen, platform, programme)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(host, path) DO UPDATE SET
                status = excluded.status,
                bytes_read = excluded.bytes_read,
                kind = excluded.kind,
                exists_flag = excluded.exists_flag,
                snippet = excluded.snippet,
                last_seen = excluded.last_seen,
                platform = CASE WHEN excluded.platform != '' THEN excluded.platform
                                ELSE probes.platform END,
                programme = CASE WHEN excluded.programme != '' THEN excluded.programme
                                 ELSE probes.programme END
            """,
            (host, path, status, bytes_read, kind, 1 if exists else 0, snippet,
             now, now, platform, programme),
        )

    def attribute(self, host: str, platform: str, programme: str,
                  evidence: str = "") -> int:
        """Attach provenance to rows that already exist, and say what proved it.

        Used when a host's scope is established after the fact -- typically by
        finding it in a programme's asset list that was already cached. The
        alternative, re-probing to "rediscover" the host, would be a request made
        before the authorisation was known, which is the wrong order.

        Only ever called with a scope finding that was actually read. A guessed
        provenance would authorise a probe that was never authorised, so the
        evidence string is required rather than optional.

        Returns the number of rows changed.
        """
        if not evidence.strip():
            raise ValueError(
                f"attributing {host!r} to {programme!r} without evidence"
            )
        cur = self.conn.execute(
            "UPDATE probes SET platform = ?, programme = ? "
            "WHERE host = ? AND (programme = '' OR programme != ?)",
            (platform, programme, host, programme),
        )
        return cur.rowcount

    def mark_rejected(self, host: str, path: str) -> None:
        """A hit recorded before the shape rules improved.

        The table keeps what the sweep believed at the time, and a belief that a
        later rule contradicts has to be corrected rather than left in the count.
        The hit rate is computed from these rows, so leaving one stale row makes the
        number wrong forever.
        """
        self.conn.execute(
            "UPDATE probes SET exists_flag = 0, kind = 'rejected', last_seen = ? "
            "WHERE host = ? AND path = ?",
            (time.time(), host, path),
        )

    def commit(self) -> None:
        self.conn.commit()

    def hosts(self) -> set[str]:
        return {row["host"] for row in self.conn.execute("SELECT DISTINCT host FROM probes")}

    def hits(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM probes WHERE exists_flag = 1 AND kind != 'meta' "
                "ORDER BY last_seen DESC"
            )
        )

    def counts(self) -> dict:
        total = self.conn.execute("SELECT COUNT(*) FROM probes").fetchone()[0]
        hosts = self.conn.execute("SELECT COUNT(DISTINCT host) FROM probes").fetchone()[0]
        hits = self.conn.execute(
            "SELECT COUNT(*) FROM probes WHERE exists_flag = 1"
        ).fetchone()[0]
        real = self.conn.execute(
            "SELECT COUNT(*) FROM probes WHERE exists_flag = 1 AND kind != 'meta'"
        ).fetchone()[0]
        refused = self.conn.execute("SELECT COUNT(*) FROM refusals").fetchone()[0]
        return {
            "paths": total,
            "hosts": hosts,
            "refused": refused,
            "hits": hits,
            "interesting": real,
            "hit_rate": round(100.0 * real / total, 2) if total else 0.0,
        }

    def close(self) -> None:
        self.conn.close()
