"""One SQLite store for targets, links, chains and findings.

This replaces three separate databases -- probes, ledger and hunt -- that shared
no key. A finding in the hunt store could not name the probe that measured its
input link, so the one relationship that decides whether a finding is real was
the one the schema could not express.

The schema here has one idea: a link is measured once and referenced by every
chain that needs it. That is the whole difference. A measurement made while
refuting one hypothesis is immediately available to the next, which is what the
eight refutations in the previous phase would have needed and did not have.

Enforcement lives in save_finding: a vector is refused when the chain is not
scoreable. The refusal is a schema-level fact, not a convention, because a
convention is what failed twice.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from kataha.core.chain import Chain, Link, LinkState, Role

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    name         TEXT PRIMARY KEY,
    version      TEXT NOT NULL DEFAULT '',
    surface      TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    key          TEXT PRIMARY KEY,
    statement    TEXT NOT NULL,
    state        TEXT NOT NULL,
    evidence     TEXT NOT NULL DEFAULT '',
    measured_at  TEXT NOT NULL DEFAULT '',
    target       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS chains (
    finding_id   TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chain_links (
    finding_id   TEXT NOT NULL REFERENCES chains(finding_id),
    position     INTEGER NOT NULL,
    link_key     TEXT NOT NULL REFERENCES links(key),
    role         TEXT NOT NULL,
    PRIMARY KEY (finding_id, position)
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id   TEXT PRIMARY KEY REFERENCES chains(finding_id),
    title        TEXT NOT NULL,
    cvss_vector  TEXT NOT NULL DEFAULT '',
    refusals     TEXT NOT NULL DEFAULT '[]',
    created_at   TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class ChainStore:
    """Persistent store where a chain, not a finding, is the unit of record."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.conn.close()

    def add_target(self, name, version="", surface=""):
        self.conn.execute(
            "INSERT INTO targets(name, version, surface, created_at) VALUES(?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET version=excluded.version, surface=excluded.surface",
            (name, version, surface, _now()),
        )
        self.conn.commit()

    def targets(self):
        return [r["name"] for r in self.conn.execute("SELECT name FROM targets ORDER BY name")]

    def put_link(self, link, target=""):
        """Insert or replace a measured link.

        Replacing is deliberate: a link re-measured later supersedes the earlier
        reading, and the earlier one is then wrong rather than merely old.
        """
        self.conn.execute(
            "INSERT INTO links(key, statement, state, evidence, measured_at, target) "
            "VALUES(?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
            "statement=excluded.statement, state=excluded.state, "
            "evidence=excluded.evidence, measured_at=excluded.measured_at, target=excluded.target",
            (link.key, link.statement, link.state.value, link.evidence, link.measured_at, target),
        )
        self.conn.commit()

    def link(self, key):
        row = self.conn.execute("SELECT * FROM links WHERE key=?", (key,)).fetchone()
        if row is None:
            return None
        return Link(
            key=row["key"],
            statement=row["statement"],
            state=LinkState(row["state"]),
            evidence=row["evidence"],
            measured_at=row["measured_at"],
        )

    def unmeasured(self):
        rows = self.conn.execute("SELECT * FROM links WHERE state=?", (LinkState.UNMEASURED.value,))
        return [
            Link(key=r["key"], statement=r["statement"], state=LinkState.UNMEASURED)
            for r in rows
        ]

    def put_chain(self, chain, target=""):
        self.conn.execute(
            "INSERT INTO chains(finding_id, title, target, created_at) VALUES(?,?,?,?) "
            "ON CONFLICT(finding_id) DO UPDATE SET title=excluded.title, target=excluded.target",
            (chain.finding_id, chain.title, target, _now()),
        )
        self.conn.execute("DELETE FROM chain_links WHERE finding_id=?", (chain.finding_id,))
        for i, cl in enumerate(chain.links):
            self.conn.execute(
                "INSERT INTO chain_links(finding_id, position, link_key, role) VALUES(?,?,?,?)",
                (chain.finding_id, i, cl.link.key, cl.role.value),
            )
        self.conn.commit()

    def chain(self, finding_id):
        row = self.conn.execute("SELECT * FROM chains WHERE finding_id=?", (finding_id,)).fetchone()
        if row is None:
            return None
        c = Chain(finding_id=row["finding_id"], title=row["title"])
        rows = self.conn.execute(
            "SELECT cl.role, l.key, l.statement, l.state, l.evidence, l.measured_at "
            "FROM chain_links cl JOIN links l ON l.key=cl.link_key "
            "WHERE cl.finding_id=? ORDER BY cl.position",
            (finding_id,),
        )
        for r in rows:
            c.add(
                Link(
                    key=r["key"],
                    statement=r["statement"],
                    state=LinkState(r["state"]),
                    evidence=r["evidence"],
                    measured_at=r["measured_at"],
                ),
                Role(r["role"]),
            )
        return c

    def save_finding(self, chain, cvss_vector=""):
        """Store a finding, refusing a vector the chain cannot support.

        Returns (accepted, reason). When refused, the finding is still stored --
        with an empty vector and the reason attached -- because a refused finding
        is a hypothesis worth keeping, not an error to discard.
        """
        ok, reason = chain.scoreable()
        if cvss_vector.strip() and not ok:
            self.conn.execute(
                "INSERT INTO findings(finding_id, title, cvss_vector, refusals, created_at) "
                "VALUES(?,?,'',?,?) ON CONFLICT(finding_id) DO UPDATE SET "
                "cvss_vector='', refusals=excluded.refusals",
                (chain.finding_id, chain.title, json.dumps([reason]), _now()),
            )
            self.conn.commit()
            return False, reason

        self.conn.execute(
            "INSERT INTO findings(finding_id, title, cvss_vector, refusals, created_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(finding_id) DO UPDATE SET "
            "cvss_vector=excluded.cvss_vector, refusals=excluded.refusals",
            (chain.finding_id, chain.title, cvss_vector, json.dumps([] if ok else [reason]), _now()),
        )
        self.conn.commit()
        return (ok or not cvss_vector.strip()), reason

    def scorable_findings(self):
        rows = self.conn.execute("SELECT finding_id FROM findings WHERE cvss_vector != ''")
        return [r["finding_id"] for r in rows]

    def next_measurements(self, limit=20):
        """What to measure next, as (link_key, statement).

        Ordered by how many chains would be unblocked, then by key. A link that
        blocks four findings is worth measuring before one that blocks none.
        """
        sql = ("SELECT l.key, l.statement, COUNT(cl.finding_id) AS chains, "
               "MIN(CASE cl.role WHEN 'entry' THEN 0 WHEN 'middle' THEN 1 ELSE 2 END) AS rank "
               "FROM links l LEFT JOIN chain_links cl ON cl.link_key = l.key "
               "WHERE l.state = ? GROUP BY l.key "
               "ORDER BY rank ASC, chains DESC, l.key ASC LIMIT ?")
        rows = self.conn.execute(sql, (LinkState.UNMEASURED.value, limit))
        return [(r["key"], r["statement"]) for r in rows]
