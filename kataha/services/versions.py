"""What a GHSA version range says about the shipped world.

An advisory states two things that matter and one that matters more:

* the range of affected versions, written as comparators
* the first version that carries the fix

When the second is absent, no fixed release exists. Every version in the range is
affected *now*, and anyone running the package is exposed until a release lands.
That is the category worth spending rounds on, and it is decidable from the
advisory alone -- no clone, no build, no network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from kataha.core.models import Advisory

_COMPARATOR = re.compile(r"^\s*(>=|<=|>|<|=|==)\s*([0-9][0-9A-Za-z.\-+]*)\s*$")


def parse_range(text: str) -> list[tuple[str, str]]:
    """Split a GHSA range into (operator, version) pairs.

    GHSA writes ranges as comma-separated comparators, with "*" for everything.
    Anything unparseable is dropped rather than guessed at: a wrong range is worse
    than no range.
    """
    out: list[tuple[str, str]] = []
    for part in (text or "").split(","):
        part = part.strip()
        if not part:
            continue
        if part in ("*", ">= 0", ">=0"):
            out.append((">=", "0"))
            continue
        m = _COMPARATOR.match(part)
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def _key(version: str) -> tuple:
    """Sortable form of a version string.

    Numeric segments compare as numbers, everything else as text, so 2.0.10 sorts
    above 2.0.9 rather than below it.
    """
    parts: list[tuple[int, object]] = []
    for chunk in re.split(r"[.\-+]", version or ""):
        if chunk.isdigit():
            parts.append((0, int(chunk)))
        elif chunk:
            parts.append((1, chunk))
    return tuple(parts)


def in_range(version: str, comparators: list[tuple[str, str]]) -> bool:
    """Whether a version satisfies every comparator."""
    if not comparators:
        return False
    key = _key(version)
    for op, bound in comparators:
        target = _key(bound)
        if op in (">=",) and not key >= target:
            return False
        if op in ("<=",) and not key <= target:
            return False
        if op == ">" and not key > target:
            return False
        if op == "<" and not key < target:
            return False
        if op in ("=", "==") and key != target:
            return False
    return True


@dataclass
class UnfixedProduct:
    advisory_id: str
    ecosystem: str
    package: str
    range_text: str
    severity: str


def unfixed_products(advisory: Advisory) -> list[UnfixedProduct]:
    """Products the advisory says are affected with no patched release."""
    out: list[UnfixedProduct] = []
    for product in advisory.products or []:
        if not product.get("vulnerable", True):
            continue
        # Only products that carry the field can answer the question. NVD lists
        # affected CPEs with version "*" and no first_patched key at all; treating
        # an absent field as "no patch exists" turned 105 CPE rows into claims that
        # Cisco, Oracle and HP had shipped no fix.
        if "first_patched" not in product:
            continue
        if product.get("first_patched"):
            continue
        range_text = (product.get("version") or "").strip()
        comparators = parse_range(range_text)
        if not comparators:
            continue
        # "*" from a source that does carry the field still says nothing specific.
        if all(bound == "0" for _, bound in comparators):
            continue
        out.append(
            UnfixedProduct(
                advisory_id=advisory.ident,
                ecosystem=(product.get("vendor") or "").strip(),
                package=(product.get("product") or "").strip(),
                range_text=range_text,
                severity=getattr(advisory.severity, "value", str(advisory.severity)),
            )
        )
    return out


def collect(advisories: list[Advisory]) -> list[UnfixedProduct]:
    """Every unfixed product across a corpus, worst severity first."""
    out: list[UnfixedProduct] = []
    for advisory in advisories:
        out.extend(unfixed_products(advisory))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda p: (order.get(p.severity, 9), p.advisory_id))
    return out
