"""Program policy analysis: extract out-of-scope rules before spending effort."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .client import H1Client

CACHE = Path("runs/global/policies")

# Phrases that usually mean "we will close this as informative".
OUT_OF_SCOPE_MARKERS = (
    "out of scope", "out-of-scope", "not eligible", "will not be",
    "informative", "not accepted", "excluded", "no bounty",
)

# Vulnerability classes a researcher should avoid wasting time on.
CLASS_PATTERNS = {
    "verbose-errors": r"(verbose|descriptive).{0,40}(error|message)|path disclosure|stack trace",
    "banner-grabbing": r"banner grab|server information|version disclosure",
    "spf-dmarc": r"spf|dmarc|dkim",
    "rate-limit": r"lack of rate limit|rate limiting.{0,30}(not|absent)",
    "clickjacking": r"clickjack",
    "csrf-generic": r"csrf",
    "self-xss": r"self[- ]xss",
    "bruteforce": r"brute[- ]?forc",
    "dos": r"denial of service|\bdos\b|\bddos\b",
    "social-engineering": r"social engineering|phishing",
    "automated-scans": r"automated (tool|scan)|scanner output|reports from automated",
    "ssl-tls": r"ssl|tls|cipher",
    "missing-headers": r"security header|hsts|content-security-policy",
    "email-spoofing": r"email spoof|spoofing",
    "subdomain-takeover": r"subdomain takeover",
    "open-redirect": r"open redirect",
    "logout-csrf": r"logout csrf",
    "user-enum": r"user enumeration|username enumeration|email enumeration",
}


@dataclass
class PolicySummary:
    handle: str
    length: int = 0
    out_of_scope_classes: list[str] = field(default_factory=list)
    in_scope_classes: list[str] = field(default_factory=list)
    rate_limit: str = ""
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "handle": self.handle,
            "length": self.length,
            "out_of_scope": self.out_of_scope_classes,
            "in_scope": self.in_scope_classes,
            "rate_limit": self.rate_limit,
            "notes": self.notes,
        }


# Section headings differ wildly between programs, so match on intent.
OOS_HEADINGS = (
    "out of scope", "out-of-scope", "non-qualifying", "non qualifying",
    "not eligible", "excluded", "will not be accepted", "dos and don",
)
IN_HEADINGS = (
    "in scope", "in-scope", "qualifying vulnerabilities", "in scope assets",
    "scope", "what qualifies",
)


def _section_by_heading(policy: str, wanted: tuple[str, ...]) -> str:
    """Return the body of the first heading whose text matches any keyword."""
    lines = policy.splitlines()
    start = -1
    level = 0
    for i, line in enumerate(lines):
        m = re.match(r"^(#{1,6})\s*(.+)$", line)
        if not m:
            continue
        title = m.group(2).strip().lower()
        if any(w in title for w in wanted):
            start = i + 1
            level = len(m.group(1))
            break
    if start < 0:
        return ""
    body: list[str] = []
    for line in lines[start:]:
        m = re.match(r"^(#{1,6})\s", line)
        if m and len(m.group(1)) <= level:
            break
        body.append(line)
    return "\n".join(body)


def _section(policy: str, name: str) -> str:
    return _section_by_heading(policy, (name.lower(),))


def analyse(handle: str, policy: str) -> PolicySummary:
    s = PolicySummary(handle=handle, length=len(policy))
    if not policy:
        s.notes.append("no policy text")
        return s

    oos = _section_by_heading(policy, OOS_HEADINGS)
    ins = _section_by_heading(policy, IN_HEADINGS)

    for name, pattern in CLASS_PATTERNS.items():
        if oos and re.search(pattern, oos, re.I):
            s.out_of_scope_classes.append(name)
        if ins and re.search(pattern, ins, re.I):
            s.in_scope_classes.append(name)

    m = re.search(r"(\d+)\s*(?:requests?|req(?:uests)?)\s*(?:per|/)\s*(?:second|sec)", policy, re.I)
    if m:
        s.rate_limit = m.group(1) + " req/sec"

    for marker in ("no automated", "automated tools", "scanner"):
        if re.search(marker, policy, re.I):
            s.notes.append("automated-scan restriction mentioned")
            break

    return s


def fetch_and_cache(client: H1Client, handle: str, *, refresh: bool = False) -> str:
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / (handle + ".md")
    if path.exists() and not refresh:
        return path.read_text(encoding="utf-8")
    attrs = client.program(handle).get("attributes") or {}
    policy = attrs.get("policy") or ""
    path.write_text(policy, encoding="utf-8")
    return policy


def summarise(client: H1Client, handles: list[str], *, refresh: bool = False) -> list[PolicySummary]:
    out: list[PolicySummary] = []
    for h in handles:
        try:
            policy = fetch_and_cache(client, h, refresh=refresh)
        except Exception as exc:  # noqa: BLE001
            s = PolicySummary(handle=h)
            s.notes.append("fetch failed: " + str(exc)[:80])
            out.append(s)
            continue
        out.append(analyse(h, policy))
    return out


def blocking_classes(summary: PolicySummary, proposed: list[str]) -> list[str]:
    """Return which of the proposed finding classes the program excludes."""
    return [c for c in proposed if c in summary.out_of_scope_classes]
