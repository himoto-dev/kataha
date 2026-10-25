"""Choose programmes where work is both allowed and likely to pay.

Two questions, in this order:

1. Does the policy allow automated work at all? A programme that forbids scanners
   is not a candidate no matter how wide its scope, and this is checked before
   anything else so a high score can never outrank a prohibition.
2. Among the ones that allow it, which are least picked over? A programme that
   started last month has had far fewer eyes than one that has been running since
   2013, and the scope is usually wider before people have trampled it.

The score is an ordering device, not a probability. It says "look here first", and
nothing about the expected reward.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from kataha.ports.platform import Program

# Wording that forbids or restricts automated testing. Checked first and treated
# as decisive: a false positive here costs one skipped programme, a false negative
# costs the account.
_FORBIDS = [
    re.compile(r"no automated (?:scann|tool)", re.I),
    re.compile(r"(?:do not|don't|must not|may not)\s+(?:run|use|perform)\s+(?:any\s+)?"
               r"(?:automated|scann)", re.I),
    re.compile(r"automated (?:scanner|scanning|tools?)\s+(?:is|are)\s+(?:not|prohibited|forbidden)", re.I),
    re.compile(r"prohibit\w*\s+(?:the\s+use\s+of\s+)?(?:automated|scanner)", re.I),
    re.compile(r"no (?:scanners|automated testing)", re.I),
    re.compile(r"scanners?\s+(?:are|is)\s+(?:not allowed|prohibited|forbidden)", re.I),
]

_ALLOWS = [
    re.compile(r"automated (?:scanner|scanning|tools?)\s+(?:is|are)\s+"
               r"(?:allowed|permitted|welcome|fine|ok)", re.I),
    re.compile(r"(?:you may|feel free to)\s+(?:run|use)\s+(?:automated|scanners?)", re.I),
]


@dataclass
class Assessment:
    program: Program
    allowed: bool
    forbids: bool
    allows_explicitly: bool
    score: float
    reasons: list[str] = field(default_factory=list)


def policy_allows_automation(policy: str) -> tuple[bool, bool, bool]:
    """(allowed, forbids, allows_explicitly).

    Delegates the prohibition reading to policyparse, which knows the phrasings
    programmes actually use. The local patterns here missed the "excessive traffic"
    clause and concluded that 289 paying programmes all welcomed scanners.
    """
    from kataha.services.policyparse import facts

    text = policy or ""
    parsed = facts(text)
    forbids = parsed.forbids_automation
    allows = any(rx.search(text) for rx in _ALLOWS)
    return (not forbids), forbids, allows


def _months_since(stamp: str) -> float:
    if not stamp:
        return 0.0
    try:
        started = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    now = datetime.now(timezone.utc)
    return max(0.0, (now - started).days / 30.44)


def assess(program: Program, now_months: float | None = None) -> Assessment:
    """Score one programme. Prohibition dominates everything else."""
    allowed, forbids, explicit = policy_allows_automation(program.policy)
    reasons: list[str] = []

    if forbids:
        return Assessment(program, False, True, explicit, 0.0,
                          ["policy forbids automated scanning"])

    score = 0.0

    # Freshness: a younger programme has had fewer eyes. Capped at three years so
    # an old programme is not pushed to negative infinity, only to zero.
    age = _months_since(program.started_accepting_at)
    freshness = max(0.0, 1.0 - age / 36.0)
    score += 30.0 * freshness
    if age:
        reasons.append(f"accepting reports for {age:.0f} months")

    if program.gold_standard_safe_harbor:
        score += 20.0
        reasons.append("gold-standard safe harbour")
    if explicit:
        score += 15.0
        reasons.append("policy explicitly permits automated testing")
    if program.open_scope:
        score += 10.0
        reasons.append("open scope")
    if program.offers_bounty:
        score += 10.0
    if program.max_severity.value in ("critical", "high"):
        score += 5.0
    if program.submission_state == "open":
        score += 5.0
    else:
        reasons.append(f"submission state {program.submission_state!r}")

    return Assessment(program, allowed, forbids, explicit, round(score, 2), reasons)


def rank(programs: list[Program], limit: int | None = None) -> list[Assessment]:
    """Programmes that allow automated work, best first."""
    scored = [assess(p) for p in programs]
    usable = [a for a in scored if a.allowed]
    usable.sort(key=lambda a: a.score, reverse=True)
    return usable[:limit] if limit else usable
