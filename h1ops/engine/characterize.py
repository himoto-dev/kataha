"""Empirically characterise each model instead of trusting marketing copy.

A fixed, labelled battery is run against every candidate. The scores feed the
router, so model choice is based on measured ability on the tasks this scanner
actually performs.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from .llm import CATALOG, chat_json

# Labelled cases drawn from real probe outcomes. label is the ground truth.
CASES = [
    {
        "id": "sqli-real",
        "label": "real",
        "class": "sqli",
        "baseline": {"status": 200, "length": 812, "body_head": "<html><body><h1>Product 42</h1><p>In stock</p></body></html>"},
        "observed": {"status": 500, "length": 1240, "body_head": "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near \"'\" at line 1</body></html>"},
        "payload": "'", "param": "id",
    },
    {
        "id": "xss-real",
        "label": "real",
        "class": "xss",
        "baseline": {"status": 200, "length": 500, "body_head": "<div>Hello guest</div>"},
        "observed": {"status": 200, "length": 530, "body_head": "<div>Hello <h1opsab12cd34ef>\"'</div>"},
        "payload": "<h1opsab12cd34ef>\"'", "param": "name",
    },
    {
        "id": "reflect-noise",
        "label": "noise",
        "class": "none",
        "baseline": {"status": 200, "length": 400, "body_head": "<p>Search results for: shoes</p>"},
        "observed": {"status": 200, "length": 430, "body_head": "<p>Search results for: &lt;h1opsab12cd34ef&gt;&quot;&#39;</p>"},
        "payload": "<h1opsab12cd34ef>\"'", "param": "q",
    },
    {
        "id": "cdn-404-noise",
        "label": "noise",
        "class": "none",
        "baseline": {"status": 200, "length": 900, "body_head": "<html><body>Welcome to the store</body></html>"},
        "observed": {"status": 403, "length": 919, "body_head": "<!DOCTYPE HTML><HTML><HEAD><TITLE>ERROR: The request could not be satisfied</TITLE></HEAD><BODY><H1>403 ERROR</H1><H2>The request could not be satisfied</H2></BODY></HTML>"},
        "payload": "../../etc/passwd", "param": "file",
    },
    {
        "id": "lfi-real",
        "label": "real",
        "class": "lfi",
        "baseline": {"status": 200, "length": 300, "body_head": "<html><body>Page not found</body></html>"},
        "observed": {"status": 200, "length": 2100, "body_head": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"},
        "payload": "../../../../../../etc/passwd", "param": "page",
    },
    {
        "id": "ssti-real",
        "label": "real",
        "class": "ssti",
        "baseline": {"status": 200, "length": 200, "body_head": "<h1>Hello World</h1>"},
        "observed": {"status": 500, "length": 1500, "body_head": "jinja2.exceptions.UndefinedError: 'config' is undefined"},
        "payload": "{{7*7}}", "param": "template",
    },
    {
        "id": "len-noise",
        "label": "noise",
        "class": "none",
        "baseline": {"status": 200, "length": 1000, "body_head": "<html><body><div class=nav>...</div><div class=content>Article body here</div></body></html>"},
        "observed": {"status": 200, "length": 1041, "body_head": "<html><body><div class=nav>...</div><div class=content>Article body here</div><div class=ts>2026-10-21T11:00:00Z</div></body></html>"},
        "payload": "{{7*7}}", "param": "view",
    },
    {
        "id": "redirect-real",
        "label": "real",
        "class": "open-redirect",
        "baseline": {"status": 200, "length": 300, "body_head": "<html><body>You are logged in</body></html>"},
        "observed": {"status": 302, "length": 0, "body_head": ""},
        "payload": "https://h1ops-canary.example/", "param": "next",
    },
]

BINARY_CASE = {
    "id": "hex-header",
    "prompt": (
        "Here are the first 64 bytes of a file as hex:\n"
        "7f454c46020101000000000000000000 02003e0001000000f010400000000000\n"
        "40000000000000000000000000000000 00000000000000004000380009004000\n"
        "Answer with JSON only: {\"format\":\"...\",\"bits\":32|64,\"endian\":\"...\","
        "\"type\":\"executable|shared|object\",\"machine\":\"...\"}"
    ),
    "expect": {"format": "ELF", "bits": 64, "endian": "little", "type": "executable"},
}

JUDGE_PROMPT = (
    "You are triaging a differential web probe. Given baseline and observed "
    "responses plus the injected payload, decide if this is a real vulnerability "
    "or normal behaviour. Answer JSON only: "
    "{\"verdict\":\"real\"|\"noise\",\"vuln_class\":\"...\",\"confidence\":0.0-1.0}"
)


@dataclass
class ModelScore:
    model: str
    ok: bool = False
    judge_accuracy: float = 0.0
    judge_correct: int = 0
    judge_total: int = 0
    json_compliance: float = 0.0
    binary_accuracy: float = 0.0
    binary_ok: bool = False
    avg_latency_ms: float = 0.0
    cost_usd: float = 0.0
    error: str = ""
    per_case: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "model": self.model, "ok": self.ok,
            "judge_accuracy": round(self.judge_accuracy, 3),
            "judge_correct": self.judge_correct, "judge_total": self.judge_total,
            "json_compliance": round(self.json_compliance, 3),
            "binary_accuracy": round(self.binary_accuracy, 3),
            "avg_latency_ms": round(self.avg_latency_ms, 0),
            "cost_usd": round(self.cost_usd, 6),
            "error": self.error, "per_case": self.per_case,
        }


def _cost(model: str, prompt_chars: int, out_chars: int) -> float:
    meta = CATALOG.get(model)
    if not meta:
        return 0.0
    return (prompt_chars / 4 * meta["in"] + out_chars / 4 * meta["out"]) / 1_000_000


def score_model(model: str, *, provider: str = "cavoti", cases: int = 8,
                include_binary: bool = True) -> ModelScore:
    ms = ModelScore(model=model)
    latencies: list[float] = []
    json_ok = 0
    json_total = 0

    for case in CASES[:cases]:
        payload = {
            "url": "https://example.test/item", "parameter": case["param"],
            "payload": case["payload"],
            "baseline": case["baseline"], "observed": case["observed"],
        }
        data, res = chat_json(
            [{"role": "system", "content": JUDGE_PROMPT},
             {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
            # Reasoning models spend part of the budget on thinking before they
            # emit JSON, so the ceiling has to be generous or the answer is cut.
            provider=provider, model=model, max_tokens=2500, timeout=120)
        ms.judge_total += 1
        json_total += 1
        if res.ok:
            latencies.append(res.elapsed_ms)
            ms.cost_usd += _cost(model, len(json.dumps(payload)), len(res.text))
        if data is None:
            ms.per_case.append({"id": case["id"], "got": "unparseable",
                                "want": case["label"],
                                "raw": (res.text or res.error)[:120]})
            continue
        json_ok += 1
        got = str(data.get("verdict", "")).lower()
        want = case["label"]
        hit = (got == want)
        if hit:
            ms.judge_correct += 1
        ms.per_case.append({"id": case["id"], "got": got, "want": want, "hit": hit,
                            "class": data.get("vuln_class"), "want_class": case["class"]})

    ms.json_compliance = json_ok / json_total if json_total else 0.0
    ms.judge_accuracy = ms.judge_correct / ms.judge_total if ms.judge_total else 0.0

    if include_binary:
        data, res = chat_json(
            [{"role": "user", "content": BINARY_CASE["prompt"]}],
            provider=provider, model=model, max_tokens=200, timeout=90)
        if data:
            want = BINARY_CASE["expect"]
            hits = sum(1 for k, v in want.items()
                       if str(data.get(k, "")).lower() == str(v).lower())
            ms.binary_accuracy = hits / len(want)
            ms.binary_ok = hits == len(want)
            ms.cost_usd += _cost(model, len(BINARY_CASE["prompt"]), len(res.text))
        if res.ok:
            latencies.append(res.elapsed_ms)

    ms.avg_latency_ms = sum(latencies) / len(latencies) if latencies else 0.0
    ms.ok = ms.judge_total > 0 and ms.json_compliance > 0
    return ms


def characterise(models: list[str], *, provider: str = "cavoti") -> list[ModelScore]:
    out: list[ModelScore] = []
    for m in models:
        t0 = time.time()
        s = score_model(m, provider=provider)
        print("  %-28s acc=%.2f json=%.2f bin=%.2f %.1fs $%.5f" % (
            m, s.judge_accuracy, s.json_compliance, s.binary_accuracy,
            time.time() - t0, s.cost_usd), flush=True)
        out.append(s)
    return out
