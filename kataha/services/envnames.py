"""Read a hostname for what it says about the environment behind it.

Across 569 assets from 22 programmes on two platforms, 44 names carried a test or
acceptance marker: 7.7%. They are not spread evenly -- Port of Antwerp had 24 of
them, Uphold 13 -- and they matter because the acceptance tier is where the same
engine found a live API after three rounds of finding nothing on production.

This is name reading only. A name that says "accpt" is a hint about where to look,
never a finding, and a name that does not say it may still be one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MARKERS: dict[str, re.Pattern[str]] = {
    "acceptance": re.compile(
        r"(?:^|[.\-])(?:accpt|accept|acceptance|uat|staging|stage|stg|preprod|pre-prod|"
        r"test|testing|qa|dev|develop|development|sandbox|demo|beta|pilot|lab)(?:[.\-]|$)",
        re.I,
    ),
    "admin": re.compile(
        r"(?:^|[.\-])(?:admin|backoffice|hac|manage|manager|internal|intranet|console)"
        r"(?:[.\-]|$)",
        re.I,
    ),
    "api": re.compile(
        r"(?:^|[.\-])(?:api|apis|gateway|gw|rest|graphql|svc|service)(?:[.\-]|$)", re.I
    ),
    "infrastructure": re.compile(
        r"(?:^|[.\-])(?:jenkins|gitlab|grafana|kibana|jira|confluence|vpn|ns1|ns2|mx|"
        r"mail|smtp|ftp|ssh|status)(?:[.\-]|$)",
        re.I,
    ),
}


@dataclass
class NameFacts:
    identifier: str
    marker: str = ""

    @property
    def is_environment(self) -> bool:
        return self.marker in ("acceptance", "admin", "infrastructure")


def classify_name(identifier: str) -> NameFacts:
    """Which marker a hostname carries, if any. First match wins, by priority."""
    text = (identifier or "").strip().lower()
    if not text:
        return NameFacts(identifier="")
    for label in ("acceptance", "admin", "infrastructure", "api"):
        if MARKERS[label].search(text):
            return NameFacts(identifier=text, marker=label)
    return NameFacts(identifier=text)


def summarise(identifiers: list[str]) -> dict:
    from collections import Counter

    kinds = Counter()
    examples: dict[str, list[str]] = {}
    for ident in identifiers:
        facts = classify_name(ident)
        if not facts.marker:
            continue
        kinds[facts.marker] += 1
        examples.setdefault(facts.marker, [])
        if len(examples[facts.marker]) < 5:
            examples[facts.marker].append(ident)
    total = len(identifiers)
    marked = sum(kinds.values())
    return {
        "assets": total,
        "marked": marked,
        "share": round(100.0 * marked / total, 1) if total else 0.0,
        "kinds": dict(kinds.most_common()),
        "examples": examples,
    }
