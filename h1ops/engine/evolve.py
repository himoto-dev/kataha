"""Self-evolution: read what the last runs produced, rewrite the next strategy.

The evolover never invents capabilities. It re-weights a fixed set of levers
(payload sets, parameter priorities, depth, per-host budget, timing probes) from
observed yield, so a strategy that produced signals is tried harder and one that
produced nothing is retired.
"""

from __future__ import annotations

import json
import statistics
import time
from dataclasses import dataclass, field

from ..scanlog import ScanLog

# The levers the evolover may turn. Anything not listed here cannot change.
DEFAULT_STRATEGY = {
    "version": 1,
    "name": "baseline",
    "payloads": ["canary", "sql-quote", "sql-dquote", "ssti-math", "lfi-etc",
                 "open-redirect", "format"],
    "timing_probes": False,
    "max_params_per_url": 12,
    "max_urls_per_host": 8,
    "host_budget": 40,
    "depth": 1,
    "min_confidence": 0.35,
    "param_priority": [],
}

# Signal kinds that are worth spending more requests on.
AMPLIFY = {
    "reflection-html": 3,
    "reflection-plain": 2,
    "ssti-error": 3,
    "sql-error": 3,
    "path-error": 3,
    "debug-page": 2,
    "auth-bypass": 3,
    "timing-delta": 2,
    "length-delta": 1,
    "server-error": 1,
}

# Signals that mean "this input is inert"; stop paying for it.
SUPPRESS = {"reflection-escaped"}


@dataclass
class Evaluation:
    run_id: str = ""
    observations: int = 0
    signals: int = 0
    yield_rate: float = 0.0
    by_kind: dict = field(default_factory=dict)
    top_params: list = field(default_factory=list)
    top_hosts: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "observations": self.observations,
            "signals": self.signals,
            "yield_rate": round(self.yield_rate, 4),
            "by_kind": self.by_kind,
            "top_params": self.top_params,
            "top_hosts": self.top_hosts,
            "notes": self.notes,
        }


def evaluate(log: ScanLog, *, limit_runs: int = 5) -> Evaluation:
    ev = Evaluation()

    rows = list(log.conn.execute(
        "SELECT run_id, probes, signals FROM runs WHERE finished IS NOT NULL "
        "ORDER BY finished DESC LIMIT ?", (limit_runs,)))
    if not rows:
        ev.notes.append("no completed runs yet")
        return ev

    run_ids = [r["run_id"] for r in rows]
    ev.run_id = run_ids[0]
    placeholders = ",".join("?" for _ in run_ids)

    ev.observations = log.conn.execute(
        "SELECT COUNT(*) FROM observations WHERE run_id IN (%s)" % placeholders,
        run_ids).fetchone()[0]
    ev.signals = log.conn.execute(
        "SELECT COUNT(*) FROM signals WHERE run_id IN (%s)" % placeholders,
        run_ids).fetchone()[0]
    ev.yield_rate = ev.signals / ev.observations if ev.observations else 0.0

    for r in log.conn.execute(
            "SELECT kind, COUNT(*) n, AVG(confidence) c FROM signals "
            "WHERE run_id IN (%s) GROUP BY kind ORDER BY n DESC" % placeholders, run_ids):
        ev.by_kind[r["kind"]] = {"n": r["n"], "avg_conf": round(r["c"] or 0, 3)}

    # probe lives on the observation, not the signal, so join to recover it.
    for r in log.conn.execute(
            "SELECT o.probe AS probe, COUNT(*) n FROM signals s "
            "JOIN observations o ON o.id = s.observed_id "
            "WHERE s.run_id IN (%s) AND o.probe IS NOT NULL AND o.probe != '' "
            "GROUP BY o.probe ORDER BY n DESC LIMIT 15" % placeholders, run_ids):
        ev.top_params.append({"probe": r["probe"], "n": r["n"]})

    for r in log.conn.execute(
            "SELECT host, COUNT(*) n FROM signals WHERE run_id IN (%s) "
            "GROUP BY host ORDER BY n DESC LIMIT 15" % placeholders, run_ids):
        ev.top_hosts.append({"host": r["host"], "n": r["n"]})

    if ev.observations and ev.yield_rate < 0.01:
        ev.notes.append("yield below 1%: widen payload variety rather than repeat")
    return ev


def evolve(log: ScanLog, ev: Evaluation) -> dict:
    """Produce the next strategy from the evaluation, then persist it."""
    current = log.active_strategy()
    cfg = dict(current["config"]) if current else dict(DEFAULT_STRATEGY)
    version = (current["version"] + 1) if current else 1
    reasons: list[str] = []

    kinds = ev.by_kind
    amplifying = [k for k in kinds if k in AMPLIFY]
    inert = [k for k in kinds if k in SUPPRESS]

    # 1. Payload set: keep what fired, add depth where something responded.
    payloads = list(cfg.get("payloads", DEFAULT_STRATEGY["payloads"]))
    if "sql-error" in kinds:
        for p in ("sql-comment", "sql-dquote"):
            if p not in payloads:
                payloads.append(p)
        reasons.append("sql-error observed: adding comment/quote variants")
    if "ssti-error" in kinds or "reflection-html" in kinds:
        for p in ("ssti-math2", "ssti-math3"):
            if p not in payloads:
                payloads.append(p)
        reasons.append("template/HTML reflection observed: adding expression variants")
    if "path-error" in kinds:
        if "lfi-win" not in payloads:
            payloads.append("lfi-win")
        reasons.append("path error observed: adding Windows traversal variant")
    if "timing-delta" in kinds and not cfg.get("timing_probes"):
        cfg["timing_probes"] = True
        reasons.append("timing signal observed: enabling timing payloads")
    if not amplifying and not cfg.get("timing_probes"):
        cfg["timing_probes"] = True
        reasons.append("no amplifying signal yet: enabling timing probes to widen the net")

    # 2. Budget: spend where yield is real, shrink where it is not.
    if ev.yield_rate >= 0.02:
        cfg["max_params_per_url"] = min(int(cfg.get("max_params_per_url", 12)) + 4, 30)
        cfg["max_urls_per_host"] = min(int(cfg.get("max_urls_per_host", 8)) + 2, 20)
        reasons.append("yield >= 2%: raising per-URL budget")
    elif ev.yield_rate < 0.005 and ev.observations > 200:
        cfg["max_params_per_url"] = max(int(cfg.get("max_params_per_url", 12)) - 2, 6)
        reasons.append("yield < 0.5% over many probes: trimming per-URL budget")

    # 3. Depth: go deeper only when something at the current depth responded.
    if amplifying:
        cfg["depth"] = min(int(cfg.get("depth", 1)) + 1, 3)
        reasons.append("amplifying signal present: depth -> %d" % cfg["depth"])

    # 4. Parameter priority learned from what produced signals.
    learned: list[str] = []
    for row in ev.top_params:
        probe = row.get("probe") or ""
        if probe.startswith("param:"):
            learned.append(probe.split(":", 1)[1])
    if learned:
        cfg["param_priority"] = list(dict.fromkeys(learned + list(cfg.get("param_priority", []))))[:40]
        reasons.append("learned %d productive parameter names" % len(learned))

    # 5. Confidence gate: do not surface noise as a finding.
    if inert and not amplifying:
        cfg["min_confidence"] = min(float(cfg.get("min_confidence", 0.35)) + 0.05, 0.6)
        reasons.append("only escaped reflections: raising confidence gate")
    elif amplifying:
        cfg["min_confidence"] = max(float(cfg.get("min_confidence", 0.35)) - 0.05, 0.25)
        reasons.append("real signals present: lowering confidence gate")

    cfg["payloads"] = payloads
    cfg["version"] = version
    cfg["name"] = "evolved-v%d" % version

    score = None
    if ev.observations:
        score = round(ev.yield_rate * 100 + len(amplifying) * 2, 3)

    log.save_strategy(version=version, name=cfg["name"], config=cfg,
                      reason="; ".join(reasons) or "no change warranted", score=score)
    return {"version": version, "name": cfg["name"], "config": cfg, "reasons": reasons, "score": score}


def report(log: ScanLog) -> dict:
    """Human-readable view of where the strategy stands."""
    active = log.active_strategy()
    history = [dict(r) for r in log.conn.execute(
        "SELECT version, name, score, reason, ts FROM strategies ORDER BY version")]
    for h in history:
        h["reason"] = (h["reason"] or "")[:200]
    return {"active": active, "history": history, "summary": log.summary()}
