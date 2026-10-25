"""Run self-evolving scan cycles against real programs, respecting rate caps."""

from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from ..deepscan import HOSTNAME_RE
from ..globalscan import effective_rate
from ..scanlog import ScanLog
from .deepdive import dive
from .evolve import evaluate, evolve
from .judge import plan_next_pass
from .llm import PROVIDERS
from .router import load_scores, pick

WORKLOG = Path("runs/global/worklog.jsonl")


@dataclass
class CycleResult:
    cycle: int = 0
    handle: str = ""
    hosts: int = 0
    urls: int = 0
    probes: int = 0
    signals: int = 0
    llm_calls: int = 0
    strategy_before: str = ""
    strategy_after: str = ""
    reasons: list = field(default_factory=list)
    planner: str = ""
    top: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "cycle": self.cycle, "handle": self.handle,
            "hosts": self.hosts, "urls": self.urls, "probes": self.probes,
            "signals": self.signals, "llm_calls": self.llm_calls,
            "strategy_before": self.strategy_before,
            "strategy_after": self.strategy_after,
            "reasons": self.reasons, "planner": self.planner,
            "top": self.top[:10],
        }


def live_hosts(handle: str, limit: int = 40) -> list[str]:
    """Hosts we already know answered 200 for this program."""
    seen: list[str] = []
    if not WORKLOG.exists():
        return seen
    for line in WORKLOG.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if row.get("handle") != handle or row.get("status") != 200:
            continue
        host = str(row.get("url", "")).replace("https://", "").split("/")[0].lower()
        # Certificate and crawl data occasionally yield fragments like "http:".
        if not HOSTNAME_RE.match(host):
            continue
        if host and host not in seen:
            seen.append(host)
        if len(seen) >= limit:
            break
    return seen


def run_cycle(store, handle: str, hosts: list[str], *, cycle: int = 1,
              max_hosts: int = 6, max_urls: int = 3,
              use_planner: bool = True) -> CycleResult:
    """One pass: probe, evaluate, then let the router+planner choose the next strategy."""
    load_scores()
    res = CycleResult(cycle=cycle, handle=handle)

    cap = effective_rate(handle, 10.0)
    delay = max(1.0 / cap, 0.15) if cap > 0 else 1.0

    log = ScanLog("runs/scandata.sqlite3")
    try:
        before = log.active_strategy()
        res.strategy_before = before["name"] if before else "none"

        dive_res = dive(store, log, handle, hosts, delay=delay,
                        max_hosts=max_hosts, max_urls_per_host=max_urls)
        res.hosts = dive_res.hosts
        res.urls = dive_res.urls
        res.probes = dive_res.probes
        res.signals = dive_res.signals
        res.llm_calls = dive_res.llm_calls
        res.top = dive_res.top

        ev = evaluate(log)
        nxt = evolve(log, ev)
        res.strategy_after = nxt["name"]
        res.reasons = nxt["reasons"]

        # Ask the planner model only when a pass actually produced something.
        if use_planner and ev.signals > 0:
            role_model, why = pick("plan")
            allowed = list(nxt["config"].get("payloads", []))
            delta, err = plan_next_pass(
                evaluation=ev.as_dict(),
                current=nxt["config"],
                allowed_payloads=allowed,
                provider="cavoti",
            )
            if delta:
                merged = dict(nxt["config"])
                for k, v in delta.items():
                    if k != "_reasoning":
                        merged[k] = v
                merged["version"] = nxt["version"] + 1
                merged["name"] = "planned-v%d" % merged["version"]
                log.save_strategy(version=merged["version"], name=merged["name"],
                                  config=merged, reason=delta.get("_reasoning", "")[:300],
                                  score=None)
                res.strategy_after = merged["name"]
                res.reasons.append("planner(%s): %s" % (role_model, delta.get("_reasoning", "")[:160]))
                res.planner = role_model
            elif err:
                res.reasons.append("planner skipped: " + err[:120])
    finally:
        log.close()

    return res


def run_cycles(store, plan: list[tuple[str, int]], *, max_hosts: int = 6,
               max_urls: int = 3, sleep_between: float = 2.0) -> list[CycleResult]:
    """Run several cycles in order. plan is [(handle, n_cycles), ...]."""
    out: list[CycleResult] = []
    n = 0
    for handle, count in plan:
        hosts = live_hosts(handle, limit=40)
        if not hosts:
            print("  %s: no live hosts known, skipping" % handle, flush=True)
            continue
        for _ in range(count):
            n += 1
            t0 = time.time()
            r = run_cycle(store, handle, hosts, cycle=n,
                          max_hosts=max_hosts, max_urls=max_urls)
            print("  cycle %-2d %-14s hosts=%-2d urls=%-2d probes=%-4d signals=%-3d "
                  "llm=%-2d %-12s->%-14s %.0fs" % (
                      n, handle, r.hosts, r.urls, r.probes, r.signals,
                      r.llm_calls, r.strategy_before[:12], r.strategy_after[:14],
                      time.time() - t0), flush=True)
            out.append(r)
            time.sleep(sleep_between)
    return out
