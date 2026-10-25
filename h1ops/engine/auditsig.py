"""Audit the differential-probe signal classes.

These signals are observations, not findings. A reflection or a timing blip is
only a vulnerability when a specific context makes it one. This module measures
how many survive that test, so the pipeline's precision is a number instead of
an assumption.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ..scanlog import ScanLog

SUMMARY = Path("runs/global/audit-signals.json")

# What each signal class actually proves on its own.
SEMANTICS = {
    # Echoing input is normal behaviour. It only becomes XSS when the echo lands
    # in an executable context, which a length/reflection test cannot tell you.
    "reflection-plain": ("observation", "input echoed verbatim; context unknown"),
    # The application escaped the output correctly. This is secure behaviour.
    "reflection-escaped": ("secure-behaviour", "input echoed but correctly encoded"),
    # Mixed escaping can be a real breakout, but SPA URL embedding produces it
    # structurally, so it needs the judge.
    "reflection-partial": ("needs-judge", "mixed escaping; context-dependent"),
    # A length change with identical status is almost always nonce/timestamp noise.
    "length-delta": ("observation", "response length moved; no other evidence"),
    # Header changes are only interesting for CORS/CSP relaxations, which are
    # emitted as their own kinds.
    "header-delta": ("observation", "a header value changed"),
    # Timing without a proportional, repeatable delay is jitter.
    "timing-delta": ("needs-judge", "single timing outlier; repeatability unknown"),
    # A 5xx after a payload is worth a look but is not a finding.
    "server-error": ("needs-judge", "5xx after payload; cause unknown"),
    "cors-relaxed": ("needs-judge", "ACAO became wildcard or null"),
    "cors-credentials": ("needs-judge", "ACAC turned on"),
    "csp-removed": ("needs-judge", "CSP disappeared with same status"),
    "csp-weakened": ("needs-judge", "CSP shortened"),
    "xfo-removed": ("needs-judge", "X-Frame-Options disappeared"),
    "cookie-set-changed": ("needs-judge", "non-rotating cookie appeared or vanished"),
    "auth-bypass": ("needs-judge", "401/403 became 200 after payload"),
    "redirect-change": ("needs-judge", "200 became 3xx after payload"),
    "sql-error": ("needs-judge", "database error surfaced"),
    "ssti-error": ("needs-judge", "template engine error surfaced"),
    "path-error": ("needs-judge", "filesystem error surfaced"),
    "debug-page": ("needs-judge", "framework debug page reachable"),
    "outdated-software": ("needs-judge", "version match; exploitation unproven"),
    "graphql-introspection": ("needs-judge", "schema exposed"),
}

# Classes that cannot become a finding no matter the context.
NON_FINDING = {"secure-behaviour", "observation"}


@dataclass
class SignalAudit:
    kind: str = ""
    total: int = 0
    semantic: str = ""
    why: str = ""
    as_finding: str = ""
    detail: str = ""

    def as_dict(self) -> dict:
        return {"kind": self.kind, "total": self.total, "semantic": self.semantic,
                "why": self.why, "as_finding": self.as_finding, "detail": self.detail}


def audit_kinds(log: ScanLog) -> list[SignalAudit]:
    rows = list(log.conn.execute(
        "SELECT kind, COUNT(*) n FROM signals GROUP BY kind ORDER BY n DESC"))
    out: list[SignalAudit] = []
    for r in rows:
        kind = r["kind"]
        n = r["n"]
        semantic, why = SEMANTICS.get(kind, ("unknown", "no semantics recorded"))
        if semantic in NON_FINDING:
            as_finding = "never"
        elif semantic == "needs-judge":
            as_finding = "only-after-judge"
        else:
            as_finding = "unknown"
        out.append(SignalAudit(kind=kind, total=n, semantic=semantic, why=why,
                               as_finding=as_finding))
    return out


def measure(log: ScanLog) -> dict:
    """Precision of the signal pipeline, measured three ways."""
    audits = audit_kinds(log)

    total = sum(a.total for a in audits)
    never = sum(a.total for a in audits if a.as_finding == "never")
    needs_judge = sum(a.total for a in audits if a.as_finding == "only-after-judge")

    judged = list(log.conn.execute(
        "SELECT state, COUNT(*) n FROM signals WHERE note LIKE '%judge=%' GROUP BY state"))
    judged_by_state = {r["state"]: r["n"] for r in judged}
    judged_total = sum(judged_by_state.values())
    confirmed = judged_by_state.get("confirmed", 0)

    result = {
        "signals_total": total,
        "cannot_be_findings": never,
        "needs_judge": needs_judge,
        "judged": judged_total,
        "confirmed": confirmed,
        # Share of signals that are structurally incapable of being a finding.
        "structural_noise_share": round(never / total, 3) if total else 0.0,
        # Of the signals a human actually looked at, how many held up.
        "judge_precision": round(confirmed / judged_total, 3) if judged_total else 0.0,
        "judged_by_state": judged_by_state,
        "by_kind": [a.as_dict() for a in audits],
    }
    SUMMARY.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result
