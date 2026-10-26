"""Read a programme's policy and obey what it says.

Programme policies almost never announce permission. They enumerate what is
forbidden and sometimes cap the rate. A tool that only looks for the word
"allowed" concludes nothing, which is how the first version of this reported zero
programmes permitting automation across 289 paying programmes -- a result that said
more about the parser than about the programmes.

So this reads the policy the way it is written:

* prohibitions, including the ones phrased as excessive load rather than as
  "no scanners"
* rate caps, extracted so the scanner can honour them instead of ignoring them
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Prohibitions. Grouped so a report can say which clause a programme relied on.
_PROHIBITIONS: dict[str, list[re.Pattern[str]]] = {
    "automated_scanning": [
        re.compile(r"no automated (?:scann|tool)", re.I),
        re.compile(r"(?:do not|don't|must not|may not)\s+(?:run|use|perform)\s+"
                   r"(?:any\s+)?(?:automated|scann)", re.I),
        re.compile(r"automated (?:scanner|scanning|tools?)\s+(?:is|are)\s+"
                   r"(?:not|prohibited|forbidden)", re.I),
        re.compile(r"prohibit\w*\s+(?:the\s+use\s+of\s+)?(?:automated|scanner)", re.I),
        re.compile(r"no (?:scanners|automated testing)", re.I),
        re.compile(r"refrain from using (?:any )?(?:automated|scanner)", re.I),
        re.compile(r"avoid (?:the )?use of (?:automated|scanner|tools)", re.I),
        re.compile(r"(?:refrain|avoid)[^.]{0,60}(?:automated|scanner)", re.I),
        re.compile(r"scanners?\s+(?:are|is)\s+(?:not allowed|prohibited|forbidden)", re.I),
    ],
    "excessive_load": [
        re.compile(r"automated (?:testing|scanning)[^.]{0,80}"
                   r"(?:excessive traffic|impair service|availability)", re.I),
        re.compile(r"(?:excessive|high)[- ]volume (?:traffic|testing|requests)", re.I),
        re.compile(r"may impair (?:the )?(?:service|availability|performance)", re.I),
        re.compile(r"resource exhaustion", re.I),
    ],
    "denial_of_service": [
        re.compile(r"denial[- ]of[- ]service", re.I),
        re.compile(r"\bDoS\b"),
        re.compile(r"large[- ]payload crashes?", re.I),
    ],
    "social_engineering": [
        re.compile(r"social engineering", re.I),
        re.compile(r"phishing|vishing|pretexting", re.I),
    ],
    "physical": [
        re.compile(r"physical (?:access|intrusion|testing)", re.I),
    ],
    "spam": [
        re.compile(r"\bspam\b|bulk (?:email|messaging)", re.I),
    ],
}

# Rate caps, in the forms programmes actually write.
_RATE_PATTERNS = [
    re.compile(r"cap(?:ped)?\s+at\s+\*{0,2}(\d+(?:\.\d+)?)\s*\*{0,2}\s*"
               r"(?:queries|requests|reqs)\s*(?:per|/)\s*second", re.I),
    re.compile(r"(?:no more than|maximum of|at most|limit(?:ed)? to)\s+"
               r"(\d+(?:\.\d+)?)\s*(?:queries|requests|reqs)\s*(?:per|/)\s*second", re.I),
    re.compile(r"(\d+(?:\.\d+)?)\s*(?:queries|requests|reqs)\s*(?:per|/)\s*second", re.I),
    re.compile(r"(\d+(?:\.\d+)?)\s*(?:rps|qps)\b", re.I),
]


@dataclass
class PolicyFacts:
    forbids_automation: bool = False
    clauses: list[str] = field(default_factory=list)
    rate_limit_rps: float | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return not self.forbids_automation


def prohibitions(policy: str) -> list[str]:
    """Which prohibition clauses the policy text contains."""
    text = policy or ""
    return [name for name, patterns in _PROHIBITIONS.items()
            if any(rx.search(text) for rx in patterns)]


def rate_limit(policy: str) -> float | None:
    """The strictest requests-per-second cap stated, if any.

    When several are stated the smallest wins: obeying the loosest reading of a
    policy is the same as ignoring it.
    """
    text = policy or ""
    found: list[float] = []
    for rx in _RATE_PATTERNS:
        for m in rx.finditer(text):
            try:
                value = float(m.group(1))
            except (TypeError, ValueError):
                continue
            if 0 < value <= 1000:
                found.append(value)
    return min(found) if found else None


def facts(policy: str) -> PolicyFacts:
    """Everything the scanner needs to stay inside one programme's rules."""
    result = PolicyFacts()
    result.clauses = prohibitions(policy)
    # Only an explicit ban on scanners stops automated work outright. A ban on
    # excessive load or on DoS constrains how hard we may push, which the rate cap
    # and the single-request design already handle.
    result.forbids_automation = "automated_scanning" in result.clauses
    result.rate_limit_rps = rate_limit(policy)
    if "excessive_load" in result.clauses and result.rate_limit_rps is None:
        result.notes.append(
            "policy forbids excessive load but states no rate; keep to a couple of "
            "requests per second and stop on 429"
        )
    return result


# Report classes programmes exclude by name. This is the counterpart to the
# prohibitions above: a policy that forbids scanning also tends to say which
# findings it will not pay for, and a tool that ignores the second list spends its
# credibility on reports the programme already answered in advance.
_EXCLUSION_CLASSES: dict[str, list[re.Pattern[str]]] = {
    "missing_security_headers": [
        re.compile(r"missing (?:security )?headers?", re.I),
        re.compile(r"security headers? (?:are )?(?:not|without)", re.I),
        re.compile(r"strict-transport-security|content-security-policy", re.I),
        re.compile(r"hsts", re.I),
    ],
    "best_practice": [
        re.compile(r"best[- ]practice", re.I),
        re.compile(r"informational (?:only|reports?)", re.I),
        re.compile(r"no (?:security )?impact", re.I),
        re.compile(r"low[- ]impact", re.I),
    ],
    "version_disclosure": [
        re.compile(r"version disclosure|banner (?:grabbing|disclosure)", re.I),
        re.compile(r"software version", re.I),
    ],
    "cookie_flags": [
        re.compile(r"cookie (?:attributes?|flags?|without httponly)", re.I),
        re.compile(r"httponly|samesite", re.I),
    ],
    "automated_output": [
        re.compile(r"(?:automated|scanner) (?:output|reports?|results)", re.I),
        re.compile(r"output of (?:a|an|your) (?:scanner|tool)", re.I),
    ],
    "clickjacking": [
        re.compile(r"clickjacking", re.I),
    ],
    "rate_limiting": [
        re.compile(r"rate[- ]limit(?:ing)? (?:issues?|reports?)", re.I),
        re.compile(r"absence of rate[- ]limit", re.I),
    ],
    "self_xss": [
        re.compile(r"self[- ]xss", re.I),
    ],
    "email_spoofing": [
        re.compile(r"\b(?:spf|dkim|dmarc)\b", re.I),
        re.compile(r"email spoofing", re.I),
    ],
}


def excluded_classes(policy: str) -> set[str]:
    """Report classes this policy says it will not accept.

    Empty means the policy did not name any, which is not permission -- it is
    silence, and silence is recorded as unknown rather than as acceptance.
    """
    text = policy or ""
    if not text:
        return set()
    found: set[str] = set()
    for name, patterns in _EXCLUSION_CLASSES.items():
        if any(p.search(text) for p in patterns):
            found.add(name)
    return found


def is_excluded(report_class: str, policy: str) -> bool:
    """Whether a named class falls under this policy's exclusions."""
    return report_class in excluded_classes(policy)


# A policy can require the request to identify itself. Missing this is not a
# formatting detail: Infomaniak's programme says the User-Agent must be
# "Infomaniak-YWH-Bugbounty" for every request, and an engine that sends its own
# name is out of compliance for every single probe it makes. Reading a policy for
# prohibitions while ignoring mandated headers is reading half of it.
_UA_PATTERNS = [
    re.compile(r"user[- ]agent[^.]{0,140}?(?:must|should|shall)\s+be\s+(?:set\s+)?"
               r"(?:to\s+)?[\x60\x22\x27]([^\x60\x22\x27]{3,80})[\x60\x22\x27]", re.I),
    re.compile(r"set\s+(?:the\s+)?user[- ]agent[^.]{0,80}?"
               r"[\x60\x22\x27]([^\x60\x22\x27]{3,80})[\x60\x22\x27]", re.I),
    re.compile(r"user[- ]agent[:\s]+[\x60\x22\x27]([A-Za-z0-9._\-/ ]{3,60})"
               r"[\x60\x22\x27]", re.I),
]


def required_user_agent(policy: str) -> str | None:
    """The User-Agent a policy demands, or None when it demands none.

    None means the policy is silent on the subject. It does not mean any value is
    welcome, and it is never permission.
    """
    text = policy or ""
    if not text:
        return None
    for pattern in _UA_PATTERNS:
        match = pattern.search(text)
        if match:
            value = match.group(1).strip()
            if value and " " not in value[:3]:
                return value
    return None


def prohibited_automation_reason(policy: str) -> str:
    """The clause a programme relied on, or empty when it relied on none.

    Returning the sentence rather than a boolean lets a report say why a target was
    left alone instead of asserting that it was.
    """
    text = policy or ""
    if not text:
        return ""
    for pattern in _PROHIBITIONS.get("automated_scanning", []):
        match = pattern.search(text)
        if match:
            start = max(0, match.start() - 60)
            return " ".join(text[start:match.end() + 60].split())
    for pattern in _PROHIBITIONS.get("excessive_load", []):
        match = pattern.search(text)
        if match:
            start = max(0, match.start() - 60)
            return " ".join(text[start:match.end() + 60].split())
    return ""
