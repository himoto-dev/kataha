"""Model clients used by the orchestrator's reasoning layer.

Two providers are configured; both speak the OpenAI chat-completions shape.
Calls are deliberately rare: the orchestrator asks for a judgement only when
the deterministic layer cannot decide on its own, so cost stays bounded.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

CALL_LOG = Path("runs/global/llm-calls.jsonl")

# Published catalog. "limited" models returned capacity errors on probe, so the
# router deprioritises them rather than dropping them outright.
CATALOG: dict[str, dict] = {
    "glm-5.3-flash":          {"in": 0.01,  "out": 0.03,  "vendor": "Zhipu",     "limited": False},
    "mercury-2.5":            {"in": 0.02,  "out": 0.04,  "vendor": "Unknown",   "limited": False},
    "deepseek-v4.1-flash":    {"in": 0.029, "out": 0.044, "vendor": "DeepSeek",  "limited": False},
    "glm-5.3":                {"in": 0.03,  "out": 0.03,  "vendor": "Zhipu",     "limited": False},
    "glm-5.2":                {"in": 0.03,  "out": 0.105, "vendor": "Zhipu",     "limited": False},
    "mimo-v2.5":              {"in": 0.049, "out": 0.049, "vendor": "Unknown",   "limited": False},
    "hy3":                    {"in": 0.049, "out": 0.049, "vendor": "Unknown",   "limited": False},
    "deepseek-v4-flash":      {"in": 0.049, "out": 0.098, "vendor": "DeepSeek",  "limited": False},
    "grok-4.6":               {"in": 0.05,  "out": 0.15,  "vendor": "xAI",       "limited": False},
    "glm-5.1":                {"in": 0.08,  "out": 0.28,  "vendor": "Zhipu",     "limited": False},
    "deepseek-v4-flash-vision-exp": {"in": 0.08, "out": 0.16, "vendor": "DeepSeek", "limited": False},
    "qwen3.8-flash":          {"in": 0.09,  "out": 0.315, "vendor": "Alibaba",   "limited": True},
    "deepseek-v4-pro":        {"in": 0.15,  "out": 0.30,  "vendor": "DeepSeek",  "limited": False},
    "mimo-v2.5-pro":          {"in": 0.15,  "out": 0.30,  "vendor": "Unknown",   "limited": False},
    "minimax-m3":             {"in": 0.18,  "out": 0.72,  "vendor": "MiniMax",   "limited": True},
    "deepseek-v4-pro-0813":   {"in": 0.33,  "out": 0.66,  "vendor": "DeepSeek",  "limited": False},
    "kimi-k2.6":              {"in": 0.33,  "out": 1.371, "vendor": "Moonshot",  "limited": True},
    "kimi-k2.7-code":         {"in": 0.35,  "out": 1.454, "vendor": "Moonshot",  "limited": False},
    "qwen3.8-max":            {"in": 0.62,  "out": 0.62,  "vendor": "Alibaba",   "limited": False},
    "kimi-k3":                {"in": 1.05,  "out": 5.25,  "vendor": "Moonshot",  "limited": True},
    "Qwen-3.8-Max":           {"in": 1.2,   "out": 3.6,   "vendor": "Alibaba",   "limited": False},
}

PROVIDERS = {
    # a6api exposes many ids but only this one is actually callable for us.
    "a6api": {
        "base": "https://api.a6api.com/v1",
        "key_env": "A6API_API_KEY",
        "default_model": "deepseek-v4.1-flash-1017",
        "models": ["deepseek-v4.1-flash-1017"],
        "strict": True,
    },
    # cavoti: price-tiered pool. Prices are USD per 1M tokens as published.
    "cavoti": {
        "base": "https://cavoti.com/v1",
        "key_env": "CAVOTI_API_KEY",
        "default_model": "glm-5.3-flash",
        "models": list(CATALOG),
        "strict": False,
    },
}

# Routing tiers. Each tier names candidates in preference order; the router
# picks the first that is in the catalog and not marked limited.
TIERS = {
    "triage":  ["glm-5.3-flash", "deepseek-v4.1-flash", "mercury-2.5"],
    "judge":   ["deepseek-v4.1-flash", "glm-5.3", "deepseek-v4-flash"],
    "deep":    ["deepseek-v4-pro", "grok-4.6", "deepseek-v4-flash"],
    "plan":    ["deepseek-v4-pro", "grok-4.6", "glm-5.3"],
    "vision":  ["deepseek-v4-flash-vision-exp"],
}


def route(tier: str, *, provider: str = "cavoti") -> str:
    """Pick the cheapest model that fits the tier's intent."""
    if provider == "a6api":
        return PROVIDERS["a6api"]["default_model"]
    for name in TIERS.get(tier, TIERS["triage"]):
        meta = CATALOG.get(name)
        if meta and not meta.get("limited"):
            return name
    return PROVIDERS["cavoti"]["default_model"]


def estimate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    meta = CATALOG.get(model)
    if not meta:
        return 0.0
    return (prompt_tokens * meta["in"] + completion_tokens * meta["out"]) / 1_000_000


@dataclass
class LLMResult:
    ok: bool
    text: str = ""
    model: str = ""
    provider: str = ""
    elapsed_ms: float = 0.0
    tokens: dict = field(default_factory=dict)
    error: str = ""

    def as_dict(self) -> dict:
        return {"ok": self.ok, "provider": self.provider, "model": self.model,
                "elapsed_ms": round(self.elapsed_ms, 1), "tokens": self.tokens,
                "text": self.text[:4000], "error": self.error}


def _key(provider: str) -> str:
    cfg = PROVIDERS[provider]
    return os.environ.get(cfg["key_env"], "")


def available() -> dict[str, bool]:
    return {name: bool(_key(name)) for name in PROVIDERS}


def _log(record: dict) -> None:
    CALL_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(CALL_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def chat(messages: list[dict], *, provider: str = "a6api", model: str | None = None,
         temperature: float = 0.2, max_tokens: int = 1200,
         timeout: float = 120.0, retries: int = 2) -> LLMResult:
    """One chat completion. Returns a result object instead of raising."""
    cfg = PROVIDERS.get(provider)
    if not cfg:
        return LLMResult(False, error="unknown provider: " + provider)

    key = _key(provider)
    if not key:
        return LLMResult(False, error="no API key for " + provider)

    chosen = model or cfg["default_model"]
    url = cfg["base"].rstrip("/") + "/chat/completions"
    payload = json.dumps({
        "model": chosen,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }).encode()

    last_err = ""
    for attempt in range(retries + 1):
        t0 = time.time()
        req = urllib.request.Request(url, data=payload, method="POST")
        req.add_header("Authorization", "Bearer " + key)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = json.loads(r.read().decode("utf-8", "replace"))
            elapsed = (time.time() - t0) * 1000
            text = ""
            try:
                text = body["choices"][0]["message"]["content"] or ""
            except (KeyError, IndexError, TypeError):
                text = json.dumps(body)[:2000]
            usage = body.get("usage") or {}
            res = LLMResult(True, text=text, model=body.get("model", chosen),
                            provider=provider, elapsed_ms=elapsed, tokens=usage)
            _log({"ts": time.time(), "provider": provider, "model": chosen,
                  "ok": True, "elapsed_ms": round(elapsed, 1), "usage": usage})
            return res
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(500).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                pass
            last_err = "HTTP %d: %s" % (exc.code, detail[:200])
            if exc.code in (400, 401, 403, 404):
                break
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)[:200]
        time.sleep(1.5 * (attempt + 1))

    _log({"ts": time.time(), "provider": provider, "model": chosen,
          "ok": False, "error": last_err})
    return LLMResult(False, model=chosen, provider=provider, error=last_err)


def chat_json(messages: list[dict], *, provider: str = "a6api", model: str | None = None,
              max_tokens: int = 1200, timeout: float = 120.0) -> tuple[dict | None, LLMResult]:
    """Ask for JSON and parse it, tolerating a fenced code block."""
    res = chat(messages, provider=provider, model=model, max_tokens=max_tokens, timeout=timeout)
    if not res.ok:
        return None, res
    text = res.text.strip()
    if text.startswith("```"):
        lines = [ln for ln in text.splitlines() if not ln.strip().startswith("```")]
        text = "\n".join(lines).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        text = text[start:end + 1]
    try:
        return json.loads(text), res
    except json.JSONDecodeError:
        return None, res