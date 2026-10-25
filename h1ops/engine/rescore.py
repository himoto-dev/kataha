"""Re-score stored signals after a detector change, without re-probing.

Everything needed to re-derive a verdict is already in the log, so a detector
fix can be applied retroactively. The baseline must be matched per URL: two
URLs on the same host routinely differ in CSP, content-type and body length,
and comparing them invents signals that never existed.
"""

from __future__ import annotations

import json

from ..scanlog import ScanLog
from .signals import Baseline, detect_all


def _headers_from(raw: str) -> dict:
    try:
        return json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}


def _baseline_map(rows: list) -> dict[str, Baseline]:
    """One baseline per URL, from the observation recorded as probe='baseline'."""
    out: dict[str, Baseline] = {}
    for r in rows:
        if r["probe"] != "baseline":
            continue
        url = r["url"]
        if url in out:
            continue
        out[url] = Baseline(
            status=r["status"], length=r["length"],
            body=r["body_head"] or "",
            elapsed_ms=r["elapsed_ms"] or 0.0,
            headers=_headers_from(r["headers"]),
        )
    return out


def rescore_run(log: ScanLog, run_id: str, *, dry_run: bool = False) -> dict:
    """Recompute every signal in a run from its stored observations."""
    rows = list(log.conn.execute(
        "SELECT * FROM observations WHERE run_id=? ORDER BY id", (run_id,)))
    if not rows:
        return {"run_id": run_id, "error": "no observations"}

    baselines = _baseline_map(rows)
    if not baselines:
        return {"run_id": run_id, "error": "no baseline"}

    kept = 0
    dropped = 0
    skipped = 0
    for r in rows:
        if r["probe"] == "baseline":
            continue
        base = baselines.get(r["url"])
        if base is None:
            skipped += 1
            continue
        sigs = detect_all(
            base=base, status=r["status"], length=r["length"],
            body=r["body_head"] or "", elapsed_ms=r["elapsed_ms"] or 0.0,
            headers=_headers_from(r["headers"]), payload=r["payload"] or "",
        )
        existing = log.conn.execute(
            "SELECT id FROM signals WHERE observed_id=?", (r["id"],)).fetchone()
        if sigs and not existing:
            if not dry_run:
                log.add_signal(run_id=run_id, kind=sigs[0].kind, url=r["url"],
                               handle=r["handle"] or "", host=r["host"] or "",
                               confidence=sigs[0].confidence, detail=sigs[0].detail,
                               evidence=sigs[0].evidence, observed_id=r["id"],
                               note="rescore")
            kept += 1
        elif not sigs and existing:
            if not dry_run:
                log.conn.execute("DELETE FROM signals WHERE id=?", (existing["id"],))
            dropped += 1
        elif sigs and existing:
            kept += 1

    if not dry_run:
        log.conn.commit()
    return {"run_id": run_id, "kept": kept, "dropped": dropped, "skipped": skipped,
            "dry_run": dry_run}


def rescore_all(log: ScanLog, *, dry_run: bool = False) -> list[dict]:
    runs = [r["run_id"] for r in log.conn.execute("SELECT run_id FROM runs")]
    return [rescore_run(log, r, dry_run=dry_run) for r in runs]
