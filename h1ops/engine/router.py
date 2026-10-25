"""Capability-aware routing.

Model choice is driven by what each model measurably does well, not by price
alone. Roles map to the task shapes this scanner actually produces:

  triage   high volume, short, binary decisions on a single probe
  judge    the same decision when the probe is ambiguous or high value
  binary   structured analysis of bytes (headers, hex, disassembly fragments)
  plan     choosing the next exploration strategy from aggregate statistics
  longread large JS bundle or response triage where context length matters
"""

from __future__ import annotations

import json
from pathlib import Path

SCORES = Path("runs/global/model-scores.json")

# Filled from the measured battery; see runs/global/model-scores.json.
# Each entry: accuracy on the labelled probe battery, JSON compliance,
# binary/structured accuracy, and mean latency in ms.
MEASURED: dict[str, dict] = {}


def load_scores(path: Path = SCORES) -> dict[str, dict]:
    """Read the measured profile, tolerating a missing file."""
    global MEASURED
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return MEASURED
    MEASURED = {r["model"]: r for r in rows}
    return MEASURED


# Role definitions, derived from the measured battery rather than vendor copy.
# The measured facts that drive every choice below:
#
#   glm-5.3         acc 1.00  json 1.00  bin 1.00  ~20s   $0.000027   best all-round value
#   grok-4.6        acc 1.00  json 1.00  bin 1.00  ~18s   $0.000059   fast, huge context
#   mimo-v2.5       acc 1.00  json 1.00  bin 1.00  ~51s   $0.000045   accurate but slow
#   deepseek-v4-pro acc 1.00  json 1.00  bin 1.00  ~52s   $0.000165   strongest reasoning
#   hy3             acc 1.00  json 1.00  bin 0.00  ~12s   $0.000040   fast, no byte sense
#   glm-5.3-flash   acc 0.88  json 0.88  bin 1.00  ~4.8s  $0.000020   fast, strong on bytes
#   qwen3.8-max     acc 0.88  json 0.88  bin 1.00  ~10s   $0.000516   accurate, very costly
#   kimi-k2.7-code  acc 0.88  json 1.00  bin 1.00  ~36s   $0.000480   good, expensive
#   deepseek-v4-flash acc 0.75 json 0.75 bin 0.00 ~4.6s   $0.000043   weak, skip
#   deepseek-v4.1-flash acc 0.00 json 0.00        ~3.9s   $0.000026   writes prose, not JSON
#   mercury-2.5     acc 0.00  json 0.00           ~1.6s   $0.000012   empty output
#
# deepseek-v4.1-flash is accurate in substance but refuses to emit JSON, so it
# is routed only to prose-shaped roles where free text is acceptable.
ROLE_PREFERENCE = {
    # Bulk probe decisions: speed matters, 0.88 is enough to filter noise, and
    # it is the cheapest model that still reads bytes correctly.
    "triage": [
        ("glm-5.3-flash", "4.8s, 0.88 accuracy, perfect byte handling, near-zero cost"),
        ("glm-5.3", "perfect accuracy when a triage batch is small enough to afford it"),
        ("grok-4.6", "perfect accuracy at 18s when both of the above are unavailable"),
    ],
    # Ambiguous or high-value probe: buy correctness. glm-5.3 ties for best
    # accuracy at the lowest measured cost of the accurate set.
    "judge": [
        ("glm-5.3", "perfect accuracy, cheapest of the accurate models, 20s"),
        ("grok-4.6", "perfect accuracy with far larger context for long bodies"),
        ("deepseek-v4-pro", "perfect accuracy; reserve for genuinely hard reasoning"),
    ],
    # Bytes, headers, hex dumps, disassembly fragments. hy3 and deepseek-v4-flash
    # both scored 0.00 here despite perfect text accuracy, so they are excluded.
    "binary": [
        ("glm-5.3", "perfect structured-bytes accuracy, 20s"),
        ("grok-4.6", "perfect structured-bytes accuracy, 18s"),
        ("glm-5.3-flash", "perfect byte handling at 4.8s for bulk header triage"),
    ],
    # Strategy selection from aggregate statistics: this is the one place where
    # deeper reasoning measurably helps, so the expensive model is justified.
    "plan": [
        ("deepseek-v4-pro", "strongest multi-step reasoning; cost is amortised over a whole pass"),
        ("grok-4.6", "near-equal reasoning with 500k context"),
        ("glm-5.3", "accurate fallback at a fifth of the cost"),
    ],
    # Very large inputs where context window dominates the decision.
    "longread": [
        ("grok-4.6", "500k context with perfect accuracy"),
        ("deepseek-v4-pro", "1M context when a bundle exceeds grok's window"),
        ("glm-5.3", "accurate but shorter context"),
    ],
    # Image-bearing evidence.
    "vision": [
        ("deepseek-v4-flash-vision-exp", "the only vision model in the pool"),
    ],
    # Roles that want prose rather than JSON. deepseek-v4.1-flash is genuinely
    # good at explaining what it saw; it simply will not answer in JSON.
    "explain": [
        ("deepseek-v4.1-flash", "accurate narrative analysis at 3.9s; JSON not required here"),
        ("glm-5.3-flash", "fast narrative fallback"),
        ("glm-5.3", "most accurate narrative option"),
    ],
}

FALLBACK = "glm-5.3-flash"


# Roles whose output is prose. The accuracy battery measures JSON compliance,
# so a model that answers correctly but in prose scores zero there and must not
# be filtered out by that metric.
PROSE_ROLES = {"explain"}


def pick(role: str, *, require_accuracy: float = 0.0,
         measured: dict[str, dict] | None = None) -> tuple[str, str]:
    """Return (model, why) for a role, honouring a measured accuracy floor."""
    table = measured if measured is not None else MEASURED
    prose = role in PROSE_ROLES
    for model, why in ROLE_PREFERENCE.get(role, ROLE_PREFERENCE["triage"]):
        row = table.get(model)
        if row is None:
            return model, why
        if prose:
            # Only a model that produced no text at all is unusable here.
            if row.get("judge_total") and row.get("json_compliance", 0) == 0 \
                    and not row.get("per_case"):
                continue
            return model, why
        if not row.get("ok"):
            continue
        if row.get("judge_accuracy", 0) < require_accuracy:
            continue
        return model, why
    return FALLBACK, "fallback: nothing in the role cleared the accuracy floor"


def explain(role: str) -> dict:
    """What the router would choose and why, for one role."""
    model, why = pick(role)
    row = MEASURED.get(model, {})
    return {
        "role": role,
        "model": model,
        "why": why,
        "measured": {
            "judge_accuracy": row.get("judge_accuracy"),
            "json_compliance": row.get("json_compliance"),
            "binary_accuracy": row.get("binary_accuracy"),
            "latency_ms": row.get("avg_latency_ms"),
            "cost_usd_per_battery": row.get("cost_usd"),
        },
    }


def table() -> list[dict]:
    return [explain(r) for r in ROLE_PREFERENCE]
