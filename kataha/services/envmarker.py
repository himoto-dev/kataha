"""An environment marker is a word, not a substring.

Scanning 209 CMS references for environment markers returned three hits and all
three were wrong: `test` matched `latest`, and `internal` matched `internal-error`,
a page that is public by definition. The filter was reading a coincidence of
characters as a fact about a system.

The markers are matched as whole tokens. A marker glued to other letters is not a
marker, and a name that happens to contain one is not an environment.
"""

from __future__ import annotations

import re

# Words that name a non-production environment when they stand alone.
MARKERS = (
    "uat",
    "dev",
    "develop",
    "development",
    "test",
    "testing",
    "staging",
    "stage",
    "preprod",
    "sandbox",
    "qa",
)

# Separators a name uses between its parts.
_SPLIT = re.compile(r"[^a-z0-9]+")


def tokens(name: str) -> list[str]:
    """The parts of a reference, split on anything that is not a letter or digit."""
    return [t for t in _SPLIT.split((name or "").lower()) if t]


def markers_in(name: str) -> list[str]:
    """Markers that appear as whole tokens, in the order they appear."""
    found = []
    for token in tokens(name):
        if token in MARKERS and token not in found:
            found.append(token)
    return found


def names_environment(name: str) -> bool:
    return bool(markers_in(name))
