"""The reasoning layer: let a model judge signals the heuristics cannot settle.

Cost control is the design constraint. A model is consulted only when:
  * a signal crossed an interesting threshold, and
  * the deterministic verdict is ambiguous, or
  * the evolover needs a choice the levers cannot express.
Everything else is decided locally.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .llm import chat_json

JUDGE_SYSTEM = (
    "You are a web application security triage assistant. "
    "You receive one differential-probe result: a baseline HTTP response and a "
    "response produced by injecting a specific payload into one parameter. "
    "Decide whether the difference indicates a real vulnerability class or is "
    "explainable as normal application behaviour. "
    "Be conservative: ordinary reflection, CDN error pages, generic 404 pages, "
    "and length changes caused by echoing the input are NOT vulnerabilities. "
    "Answer with JSON only, no prose."
)

# Schema hints are sent as data, so they are plain dicts rather than JSON text.
JUDGE_SCHEMA = {
    "verdict": "one of: real, noise, needs-more",
    "vuln_class": "one of: xss, sqli, ssti, lfi, open-redirect, auth-bypass, info-leak, none",
    "confidence": "number between 0.0 and 1.0",
    "why": "one sentence",
    "next_payload": "a concrete payload to try next, or empty string",
    "next_param": "another parameter name to try, or empty string",
}

PLANNER_SYSTEM = (
    "You plan the next pass of an automated web security scanner. "
    "You are given what the previous pass observed and the levers you may turn. "
    "Choose a configuration that maximises the chance of confirming a real "
    "vulnerability while keeping request volume low. "
    "Answer with JSON only."
)

PLANNER_SCHEMA = {
    "reasoning": "two sentences",
    "payloads": "subset of the allowed payload names",
    "timing_probes": "boolean",
    "max_params_per_url": "integer 4-30",
    "max_urls_per_host": "integer 3-20",
    "depth": "integer 1-3",
    "min_confidence": "number 0.2-0.7",
    "param_priority": "parameter names worth trying first",
}


@dataclass
class Judgement:
    verdict: str = "noise"
    vuln_class: str = "none"
    confidence: float = 0.0
    why: str = ""
    next_payload: str = ""
    next_param: str = ""
    used_model: bool = False
    error: str = ""

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "vuln_class": self.vuln_class,
                "confidence": self.confidence, "why": self.why,
                "next_payload": self.next_payload, "next_param": self.next_param,
                "used_model": self.used_model, "error": self.error}


def _clip(text: str, n: int) -> str:
    return (text or "")[:n]


def judge_signal(*, url: str, param: str, payload_name: str, payload: str,
                 baseline_status: int, baseline_length: int, baseline_head: str,
                 observed_status: int, observed_length: int, observed_head: str,
                 signals: list[dict], provider: str = "a6api") -> Judgement:
    """Ask a model whether a fired signal is real. Falls back to heuristics."""
    strong = [s for s in signals if s.get("confidence", 0) >= 0.6]
    if not strong:
        return Judgement(verdict="noise", confidence=0.0,
                         why="no signal above 0.6; decided locally")

    prompt = {
        "url": url,
        "parameter": param,
        "payload_name": payload_name,
        "payload": _clip(payload, 200),
        "baseline": {"status": baseline_status, "length": baseline_length,
                     "body_head": _clip(baseline_head, 900)},
        "observed": {"status": observed_status, "length": observed_length,
                     "body_head": _clip(observed_head, 1400)},
        "detector_signals": [{"kind": s.get("kind"), "confidence": s.get("confidence"),
                              "detail": _clip(s.get("detail", ""), 200),
                              "evidence": _clip(s.get("evidence", ""), 500)}
                             for s in signals],
        "answer_schema": JUDGE_SCHEMA,
    }

    data, res = chat_json(
        [{"role": "system", "content": JUDGE_SYSTEM},
         {"role": "user", "content": json.dumps(prompt, ensure_ascii=False)}],
        provider=provider, max_tokens=500,
    )
    if not data:
        return Judgement(verdict="needs-more",
                         confidence=max(s.get("confidence", 0) for s in strong),
                         why="model unavailable; keeping strongest detector signal",
                         error=res.error[:200])

    return Judgement(
        verdict=str(data.get("verdict", "noise")),
        vuln_class=str(data.get("vuln_class", "none")),
        confidence=float(data.get("confidence", 0) or 0),
        why=str(data.get("why", ""))[:400],
        next_payload=str(data.get("next_payload", "") or "")[:300],
        next_param=str(data.get("next_param", "") or "")[:80],
        used_model=True,
    )


def plan_next_pass(*, evaluation: dict, current: dict, allowed_payloads: list[str],
                   provider: str = "cavoti") -> tuple[dict | None, str]:
    """Ask a model to choose the next strategy. Returns (config_delta, error)."""
    prompt = {
        "previous_pass": {
            "observations": evaluation.get("observations"),
            "signals": evaluation.get("signals"),
            "yield_rate": evaluation.get("yield_rate"),
            "by_kind": evaluation.get("by_kind"),
            "top_params": evaluation.get("top_params", [])[:10],
            "top_hosts": evaluation.get("top_hosts", [])[:10],
            "notes": evaluation.get("notes", []),
        },
        "current_strategy": {k: v for k, v in (current or {}).items()
                             if k not in ("version", "name")},
        "allowed_payloads": allowed_payloads,
        "answer_schema": PLANNER_SCHEMA,
    }
    data, res = chat_json(
        [{"role": "system", "content": PLANNER_SYSTEM},
         {"role": "user", "content": json.dumps(prompt, ensure_ascii=False)}],
        provider=provider, max_tokens=800,
    )
    if not data:
        return None, res.error[:200]

    allowed = set(allowed_payloads)
    delta: dict = {}
    if isinstance(data.get("payloads"), list):
        picked = [p for p in data["payloads"] if p in allowed]
        if picked:
            delta["payloads"] = picked
    if isinstance(data.get("timing_probes"), bool):
        delta["timing_probes"] = data["timing_probes"]
    for key, lo, hi in (("max_params_per_url", 4, 30), ("max_urls_per_host", 3, 20), ("depth", 1, 3)):
        v = data.get(key)
        if isinstance(v, (int, float)):
            delta[key] = max(lo, min(int(v), hi))
    v = data.get("min_confidence")
    if isinstance(v, (int, float)):
        delta["min_confidence"] = max(0.2, min(float(v), 0.7))
    if isinstance(data.get("param_priority"), list):
        delta["param_priority"] = [str(p)[:40] for p in data["param_priority"][:40]]
    delta["_reasoning"] = str(data.get("reasoning", ""))[:400]
    return delta, ""
