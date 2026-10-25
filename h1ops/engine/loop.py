"""Run the audit → improve → re-measure loop without human intervention.

The loop is deliberately narrow: it audits what is measurable, applies the
remedies that are implemented, re-measures, and stops when the largest remaining
defect has no automated remedy. It never edits code; it only invokes the
remedies that already exist and records what it observed.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..scanlog import ScanLog
from .auditsig import measure as measure_signals
from .auditrun import audit_software_signals
from .improve import Improvement, history, load_summary, plan, project_precision, record
from .reclassify import reclassify

LOOP_LOG = Path("runs/global/loop.jsonl")

# Defects whose remedy is already implemented, so the loop can observe the
# improvement by re-measuring instead of waiting for a human.
REMEASURABLE = {"client-side-library", "version-misread", "static-catchall"}
REMEASURE_LIMIT = 40


@dataclass
class LoopRound:
    n: int = 0
    precision_before: float = 0.0
    precision_after: float = 0.0
    action: str = ""
    reason: str = ""
    demoted: int = 0
    stop_reason: str = ""

    def as_dict(self) -> dict:
        return {"round": self.n,
                "precision_before": round(self.precision_before, 3),
                "precision_after": round(self.precision_after, 3),
                "action": self.action, "reason": self.reason,
                "demoted": self.demoted, "stop_reason": self.stop_reason}


def _write(rounds: list[LoopRound], stop: str) -> None:
    LOOP_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(LOOP_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": time.time(), "rounds": [r.as_dict() for r in rounds],
                             "stop": stop}, ensure_ascii=False) + "\n")


def run(*, max_rounds: int = 5) -> dict:
    """Iterate until nothing automated remains, or the round cap is hit."""
    log = ScanLog("runs/scandata.sqlite3")
    rounds: list[LoopRound] = []
    stop = "round-cap"
    try:
        for n in range(1, max_rounds + 1):
            r = LoopRound(n=n)
            summary = load_summary()
            p = plan(summary)
            r.precision_before = p["precision"]

            # Telemetry demotion is always safe and is the first lever.
            before_candidates = log.conn.execute(
                "SELECT COUNT(*) FROM signals WHERE state != 'telemetry'").fetchone()[0]
            rc = reclassify(log, dry_run=False)
            r.demoted = rc.demoted
            after_candidates = log.conn.execute(
                "SELECT COUNT(*) FROM signals WHERE state != 'telemetry'").fetchone()[0]

            if rc.demoted:
                r.action = "reclassify: demoted %d telemetry signals" % rc.demoted
                r.reason = "signal-telemetry"
                m = measure_signals(log)
                r.precision_after = m.get("judge_precision", 0.0)
                rounds.append(r)
                record(Improvement(version=0, reason="signal-telemetry",
                                   count=rc.demoted,
                                   precision_before=r.precision_before,
                                   precision_after=r.precision_after,
                                   action=r.action, auto=True))
                continue

            # Nothing left to demote. If the top defect is one whose fix is
            # already in the scanner, the only way to observe the improvement is
            # to re-measure the affected detections; do that rather than stop.
            nxt = p.get("next")
            if nxt and nxt.get("auto") and nxt["reason"] in REMEASURABLE:
                r.action = "re-measure: auditing %s detections against live hosts" % nxt["reason"]
                r.reason = nxt["reason"]
                # Bounded: a round must finish in a predictable time. The full
                # audit is a separate job; the loop only needs enough evidence
                # to decide whether precision moved.
                res = audit_software_signals(log, limit=REMEASURE_LIMIT, delay=0.2)
                r.precision_after = res.precision
                rounds.append(r)
                record(Improvement(version=0, reason=nxt["reason"],
                                   count=res.checked,
                                   precision_before=r.precision_before,
                                   precision_after=r.precision_after,
                                   action=r.action, auto=True))
                continue
            if nxt:
                projected = project_precision(summary, nxt["reason"])
                r.action = "no automated remedy applied"
                r.reason = nxt["reason"]
                r.precision_after = r.precision_before
                r.stop_reason = ("next defect %r needs %s (projected %.3f)"
                                 % (nxt["reason"],
                                    "a manual decision" if not nxt["auto"] else "a rescan",
                                    projected))
                rounds.append(r)
                stop = "awaiting-rescan-or-decision"
            else:
                r.stop_reason = "no actionable defect remains"
                rounds.append(r)
                stop = "clean"
            break
    finally:
        log.close()

    _write(rounds, stop)
    return {"rounds": [r.as_dict() for r in rounds], "stop": stop,
            "history": history()[-5:]}


def status() -> dict:
    """Where the loop stands right now, without changing anything."""
    summary = load_summary()
    p = plan(summary)
    return {
        "precision": p["precision"],
        "checked": p["checked"],
        "true_positive": p["true_positive"],
        "false_positive": p["false_positive"],
        "actionable": p["actionable"],
        "blocked": p["blocked"],
        "next": p["next"],
        "recent_rounds": [
            json.loads(line) for line in
            (LOOP_LOG.read_text(encoding="utf-8").splitlines()[-3:]
             if LOOP_LOG.exists() else [])
            if line.strip()
        ],
    }
