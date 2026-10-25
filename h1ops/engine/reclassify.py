"""Reclassify stored signals so the signal table only holds candidates.

A signal table that is 88% telemetry cannot be reasoned about. Signals that
cannot become findings are demoted to observations, keeping their evidence but
removing them from the candidate pool. The operation is reversible: nothing is
deleted, only the state is changed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..scanlog import ScanLog
from .auditsig import NON_FINDING, SEMANTICS

LOG = Path("runs/global/reclassify-history.jsonl")


@dataclass
class ReclassResult:
    scanned: int = 0
    demoted: int = 0
    kept: int = 0
    by_kind: dict = field(default_factory=dict)
    signals_before: int = 0
    signals_after: int = 0

    def as_dict(self) -> dict:
        return {"scanned": self.scanned, "demoted": self.demoted, "kept": self.kept,
                "by_kind": dict(self.by_kind),
                "signals_before": self.signals_before,
                "signals_after": self.signals_after}


def reclassify(log: ScanLog, *, dry_run: bool = False) -> ReclassResult:
    """Demote every signal whose class cannot become a finding."""
    res = ReclassResult()
    res.signals_before = log.conn.execute(
        "SELECT COUNT(*) FROM signals").fetchone()[0]

    rows = list(log.conn.execute(
        "SELECT id, kind, state FROM signals"))
    res.scanned = len(rows)

    for r in rows:
        # Already-demoted rows must not be counted again, otherwise the loop sees
        # work every round and never terminates.
        if r["state"] == "telemetry":
            res.kept += 1
            continue
        semantic, _ = SEMANTICS.get(r["kind"], ("unknown", ""))
        if semantic in NON_FINDING:
            res.demoted += 1
            res.by_kind[r["kind"]] = res.by_kind.get(r["kind"], 0) + 1
            if not dry_run:
                log.conn.execute(
                    "UPDATE signals SET state='telemetry', "
                    "note = COALESCE(note,'') || ' | demoted: cannot be a finding' "
                    "WHERE id=?", (r["id"],))
        else:
            res.kept += 1

    if not dry_run:
        log.conn.commit()
        res.signals_after = log.conn.execute(
            "SELECT COUNT(*) FROM signals WHERE state != 'telemetry'").fetchone()[0]
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(res.as_dict(), ensure_ascii=False) + "\n")
    else:
        res.signals_after = res.kept

    return res


def candidates(log: ScanLog) -> list:
    """Only the signals that could still become a finding."""
    return list(log.conn.execute(
        "SELECT * FROM signals WHERE state != 'telemetry' ORDER BY confidence DESC"))
