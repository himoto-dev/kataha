"""Self-improvement loop: audit, rank the defects, apply a fix, re-measure.

The loop never invents new detectors. It reads the measured audit, picks the
largest false-positive class that has a known remedy, records the change as a
strategy revision, and re-measures. Every step is persisted so the improvement
history can be replayed.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

SUMMARY = Path("runs/global/audit-summary.json")
HISTORY = Path("runs/global/improvement-history.jsonl")

# Remedies keyed by false-positive reason. "auto" means the fix is already
# implemented in the scanner and only needs a re-scan; "manual" means a human
# has to decide, and the loop should report it rather than act.
REMEDIES = {
    "client-side-library": {
        "auto": True,
        "fix": "software.py drops CLIENT_SIDE products before CVE matching",
        "effect": "removes the entire class from future scans",
    },
    "version-misread": {
        "auto": True,
        "fix": "version must be stated by the product (header or generator meta)",
        "effect": "rejects versions harvested from bundled asset paths",
    },
    "static-catchall": {
        "auto": True,
        "fix": "is_static_catchall requires identical bodies AND no PHP output",
        "effect": "stops treating theme-rendered 404s as static hosting",
    },
    "waf-blocked": {
        "auto": False,
        "fix": "cannot be automated: the edge blocks the probe",
        "effect": "report as unverifiable, not as a vulnerability",
    },
    "third-party": {
        "auto": True,
        "fix": "is_third_party filter on the host before probing",
        "effect": "removes vendor assets from the candidate set",
    },
    "out-of-scope": {
        "auto": True,
        "fix": "scopecheck.check before any probe",
        "effect": "removes assets the program does not cover",
    },
    "unreachable": {
        "auto": False,
        "fix": "host stopped answering; nothing to fix in the scanner",
        "effect": "reported as unverifiable",
    },
}


@dataclass
class Improvement:
    version: int = 0
    reason: str = ""
    count: int = 0
    precision_before: float = 0.0
    precision_after: float = 0.0
    action: str = ""
    auto: bool = False
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {"version": self.version, "reason": self.reason, "count": self.count,
                "precision_before": round(self.precision_before, 3),
                "precision_after": round(self.precision_after, 3),
                "action": self.action, "auto": self.auto, "ts": self.ts}


def load_summary() -> dict:
    try:
        return json.loads(SUMMARY.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def rank_defects(summary: dict) -> list[tuple[str, int]]:
    """False-positive classes ordered by how much precision they cost."""
    by_reason = summary.get("by_reason") or {}
    defects = []
    for reason, count in by_reason.items():
        if reason.startswith("version-confirmed"):
            continue
        if count <= 0:
            continue
        defects.append((reason, count))
    defects.sort(key=lambda x: -x[1])
    return defects


def plan(summary: dict | None = None) -> dict:
    """What the loop would do next, without doing it."""
    summary = summary if summary is not None else load_summary()
    defects = rank_defects(summary)
    total = summary.get("checked", 0)
    actionable = []
    blocked = []
    for reason, count in defects:
        remedy = REMEDIES.get(reason)
        if not remedy:
            blocked.append({"reason": reason, "count": count, "why": "no known remedy"})
            continue
        entry = {"reason": reason, "count": count,
                 "share": round(count / total, 3) if total else 0.0,
                 "fix": remedy["fix"], "effect": remedy["effect"],
                 "auto": remedy["auto"]}
        (actionable if remedy["auto"] else blocked).append(entry)
    return {
        "precision": summary.get("precision", 0.0),
        "checked": total,
        "true_positive": summary.get("true_positive", 0),
        "false_positive": summary.get("false_positive", 0),
        "actionable": actionable,
        "blocked": blocked,
        "next": actionable[0] if actionable else None,
    }


def next_version() -> int:
    """One past the highest version already recorded."""
    hist = history()
    return max((h.get("version", 0) for h in hist), default=0) + 1


def record(improvement: Improvement) -> None:
    """Append one improvement, assigning a monotonic version.

    The loop originally passed 100 + round, which collided across runs and made
    the history unreadable. The version is now derived from what is on disk.
    """
    HISTORY.parent.mkdir(parents=True, exist_ok=True)
    if improvement.version <= 0 or improvement.version >= 100:
        improvement.version = next_version()
    with open(HISTORY, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(improvement.as_dict(), ensure_ascii=False) + "\n")


def history() -> list[dict]:
    if not HISTORY.exists():
        return []
    out = []
    for line in HISTORY.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def project_precision(summary: dict, reason: str) -> float:
    """What precision becomes if this class is eliminated from the count."""
    tp = summary.get("true_positive", 0)
    fp = summary.get("false_positive", 0)
    by_reason = summary.get("by_reason") or {}
    removed = by_reason.get(reason, 0)
    new_fp = max(fp - removed, 0)
    return tp / (tp + new_fp) if (tp + new_fp) else 0.0
