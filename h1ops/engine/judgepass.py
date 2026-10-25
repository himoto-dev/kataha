"""Judge stored signals with the model chosen for the judge role."""

from __future__ import annotations

import json
import time

from ..scanlog import ScanLog
from .judge import judge_signal
from .router import load_scores, pick


def _headers(raw: str) -> dict:
    try:
        return json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}


def judge_pending(log: ScanLog, *, min_confidence: float = 0.35,
                  limit: int = 60, provider: str = "cavoti") -> dict:
    """Send each unjudged signal to the judge model and store the verdict."""
    load_scores()
    model, why = pick("judge", require_accuracy=1.0)

    rows = list(log.conn.execute(
        "SELECT * FROM signals WHERE state='candidate' AND confidence >= ? "
        "AND note NOT LIKE '%judge=%' ORDER BY confidence DESC, id LIMIT ?",
        (min_confidence, limit)))
    if not rows:
        return {"judged": 0, "model": model, "why": why}

    stats = {"judged": 0, "real": 0, "noise": 0, "needs-more": 0,
             "model": model, "why": why, "confirmed": []}

    for r in rows:
        obs = log.conn.execute("SELECT * FROM observations WHERE id=?",
                               (r["observed_id"],)).fetchone()
        base = log.conn.execute(
            "SELECT * FROM observations WHERE url=? AND probe='baseline' LIMIT 1",
            (r["url"],)).fetchone()
        if obs is None or base is None:
            continue

        verdict = judge_signal(
            url=r["url"], param=(r["note"] or "").split("param=")[-1].split(" ")[0],
            payload_name=(r["note"] or "").split("payload=")[-1].split(" ")[0],
            payload=obs["payload"] or "",
            baseline_status=base["status"], baseline_length=base["length"],
            baseline_head=base["body_head"] or "",
            observed_status=obs["status"], observed_length=obs["length"],
            observed_head=(obs["body_head"] or "")[:1400],
            signals=[{"kind": r["kind"], "confidence": r["confidence"],
                      "detail": r["detail"] or "", "evidence": r["evidence"] or ""}],
            provider=provider,
        )

        state = "confirmed" if verdict.verdict == "real" else (
            "noise" if verdict.verdict == "noise" else "candidate")
        log.conn.execute(
            "UPDATE signals SET state=?, note=note || ? WHERE id=?",
            (state, " | judge=%s/%s %.2f: %s" % (
                verdict.verdict, verdict.vuln_class, verdict.confidence,
                verdict.why[:220]), r["id"]))
        log.conn.commit()

        stats["judged"] += 1
        stats[verdict.verdict] = stats.get(verdict.verdict, 0) + 1
        if state == "confirmed":
            stats["confirmed"].append({
                "signal_id": r["id"], "host": r["host"], "url": r["url"],
                "kind": r["kind"], "vuln_class": verdict.vuln_class,
                "confidence": verdict.confidence, "why": verdict.why,
            })
        time.sleep(0.2)

    return stats
