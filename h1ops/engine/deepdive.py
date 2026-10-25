"""Deep dive orchestrator: crawl, discover inputs, probe differentially, evolve.

One pass = one run_id. Everything observed lands in the scan log before the
strategy is re-evaluated, so the next pass always starts from evidence.
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ..scanlog import Observation, ScanLog
from .diffprobe import establish_baseline, probe_host
from .evolve import evaluate, evolve
from .judge import judge_signal
from .params import from_html, from_js, from_url
from .signals import body_sha

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
CRAWL_CACHE = Path("runs/global/crawl-cache")


@dataclass
class DiveResult:
    run_id: str
    handle: str = ""
    hosts: int = 0
    urls: int = 0
    probes: int = 0
    signals: int = 0
    llm_calls: int = 0
    top: list = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        return {"run_id": self.run_id, "handle": self.handle, "hosts": self.hosts,
                "urls": self.urls, "probes": self.probes, "signals": self.signals,
                "llm_calls": self.llm_calls, "top": self.top[:20], "error": self.error}


def _fetch(url: str, *, timeout: float = 20.0, limit: int = 400_000) -> tuple[int, str, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ctype = (r.headers.get("content-type") or "").lower()
            return r.status, ctype, r.read(limit).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return -1, "", ""


def discover(host: str, *, max_scripts: int = 8) -> tuple[object, list[str], list[str]]:
    """Fetch the landing page and everything it references; return surfaces."""
    base_url = "https://" + host + "/"
    status, ctype, html = _fetch(base_url)
    if status == -1:
        return None, [], []

    surface = from_html(base_url, html)
    script_urls: list[str] = []
    import re as _re

    for m in _re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, _re.I):
        script_urls.append(urllib.parse.urljoin(base_url, m.group(1)))

    js_blob = ""
    for src in script_urls[:max_scripts]:
        st, _, body = _fetch(src)
        if st != -1 and body:
            js_blob += body
    if js_blob:
        surface = from_js(base_url, js_blob, surface)

    # Pages that carry their own query strings are the best probe targets: a
    # parameter only has a sink where the application actually reads it. Form
    # actions are useful too, but only when a parameter is attached, otherwise
    # the request is identical to the baseline.
    urls = [base_url]
    for m in _re.finditer(r'href=["\']([^"\']*\?[^"\']+)["\']', html, _re.I):
        cand = urllib.parse.urljoin(base_url, m.group(1))
        if cand.startswith("https://" + host) and cand not in urls:
            urls.append(cand)
    for action in surface.form_actions[:6]:
        cand = action
        if "?" not in cand and surface.form_params:
            cand = action + "?" + urllib.parse.urlencode(
                [(surface.form_params[0], "h1opsprobe7f3a")])
        if cand not in urls:
            urls.append(cand)
    for m in _re.finditer(r'href=["\']([^"\']*\?[^"\']+)["\']', html, _re.I):
        cand = urllib.parse.urljoin(base_url, m.group(1))
        if cand.startswith("https://" + host) and cand not in urls:
            urls.append(cand)

    return surface, urls, script_urls


def dive(store, log: ScanLog, handle: str, hosts: list[str], *,
         delay: float = 0.5, max_hosts: int | None = None,
         max_urls_per_host: int | None = None) -> DiveResult:
    strategy = log.active_strategy()
    cfg = strategy["config"] if strategy else {}
    run_id = "dive-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]

    res = DiveResult(run_id=run_id, handle=handle)
    log.start_run(run_id, scope="%s:%d hosts" % (handle, len(hosts)),
                  depth=cfg.get("depth", 1), strategy=cfg.get("name", "baseline"))

    budget = max_hosts or int(cfg.get("host_budget", 40))
    per_host_urls = max_urls_per_host or int(cfg.get("max_urls_per_host", 8))
    max_params = int(cfg.get("max_params_per_url", 12))
    min_conf = float(cfg.get("min_confidence", 0.35))
    include_timing = bool(cfg.get("timing_probes", False))

    def record(**kw) -> int:
        obs = Observation(run_id=kw.pop("run_id"), url=kw.pop("url"),
                          method=kw.pop("method", "GET"), **kw)
        return log.record(obs)

    for host in hosts[:budget]:
        res.hosts += 1
        surface, urls, _ = discover(host)
        if surface is None:
            continue

        ranked = surface.all_params()
        # Learned parameter names go first.
        learned = [p for p in cfg.get("param_priority", []) if p not in ranked]
        params = (learned + ranked)[:max_params]

        for url in urls[:per_host_urls]:
            res.urls += 1
            if not params:
                continue
            hp = probe_host(url, params, delay=delay, include_timing=include_timing,
                            record=record, run_id=run_id, handle=handle,
                            max_params=max_params)
            res.probes += len(hp.results)
            for r in hp.results:
                for sig in r.signals:
                    if sig.confidence < min_conf:
                        continue
                    sid = log.add_signal(
                        run_id=run_id, kind=sig.kind, url=r.url, handle=handle,
                        host=host, confidence=sig.confidence, detail=sig.detail,
                        evidence=sig.evidence, observed_id=r.observation_id,
                        note="param=%s payload=%s" % (r.param, r.payload_name),
                    )
                    res.signals += 1
                    if sig.confidence >= 0.6:
                        # Let the model settle what the heuristics cannot.
                        verdict = judge_signal(
                            url=r.url, param=r.param, payload_name=r.payload_name,
                            payload=r.payload,
                            baseline_status=hp.baseline.status if hp.baseline else 0,
                            baseline_length=hp.baseline.length if hp.baseline else 0,
                            baseline_head=hp.baseline.body[:900] if hp.baseline else "",
                            observed_status=r.status, observed_length=r.length,
                            observed_head=sig.evidence,
                            signals=[{"kind": sig.kind, "confidence": sig.confidence,
                                      "detail": sig.detail, "evidence": sig.evidence}],
                        )
                        if verdict.used_model:
                            res.llm_calls += 1
                        state = "confirmed" if verdict.verdict == "real" else (
                            "noise" if verdict.verdict == "noise" else "candidate")
                        log.conn.execute(
                            "UPDATE signals SET state=?, note=note || ? WHERE id=?",
                            (state, " | judge=%s/%s %.2f: %s" % (
                                verdict.verdict, verdict.vuln_class, verdict.confidence,
                                verdict.why[:200]), sid))
                        log.conn.commit()
                        if state != "noise":
                            res.top.append({"url": r.url, "param": r.param,
                                            "payload": r.payload_name, "kind": sig.kind,
                                            "confidence": verdict.confidence or sig.confidence,
                                            "signal_id": sid, "state": state,
                                            "vuln_class": verdict.vuln_class,
                                            "why": verdict.why,
                                            "next_payload": verdict.next_payload})

    log.finish_run(run_id, hosts=res.hosts, probes=res.probes, signals=res.signals,
                   notes="handle=%s" % handle)
    return res


def dive_and_evolve(store, handle: str, hosts: list[str], *, delay: float = 0.5,
                    max_hosts: int | None = None) -> dict:
    """One full pass: probe, then re-evaluate and persist the next strategy."""
    log = ScanLog("runs/scandata.sqlite3")
    try:
        res = dive(store, log, handle, hosts, delay=delay, max_hosts=max_hosts)
        ev = evaluate(log)
        nxt = evolve(log, ev)
        return {"dive": res.as_dict(), "evaluation": ev.as_dict(),
                "next_strategy": {"version": nxt["version"], "name": nxt["name"],
                                  "reasons": nxt["reasons"], "score": nxt["score"]}}
    finally:
        log.close()
