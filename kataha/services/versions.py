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

_COMPARATOR = re.compile(r"^\s*(>=|<=|>|<|=|==)\s*[vV]?([0-9][0-9A-Za-z.\-+]*)\s*$")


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

    A leading "v" is stripped first. Without that, "v1.4.7" splits into the
    non-numeric chunk "v1", which sorts above every numeric chunk -- so every
    v-prefixed release compared as newer than every plain one, and in_range said
    "yes" to bounds it was nowhere near. Twenty-one of twenty-four "still
    vulnerable" claims in the first run were that bug.
    """
    text = (version or "").strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    parts: list[tuple[int, object]] = []
    for chunk in re.split(r"[.\-+]", text):
        if not chunk:
            continue
        if chunk.isdigit():
            parts.append((0, int(chunk)))
        else:
            # A pre-release marker sorts below the release it precedes.
            parts.append((1, chunk.lower()))
    return tuple(parts)


def _compare(a: tuple, b: tuple) -> int:
    """Compare two version keys, treating a prerelease as older than its release.

    Plain tuple comparison gets this backwards: (1,2,0,'rc') sorts above (1,2,0)
    because it is longer, while semver says 1.2.0-rc.1 precedes 1.2.0. When one key
    is a prefix of the other, the longer key is older if its next chunk is a text
    marker and newer otherwise.
    """
    for left, right in zip(a, b):
        if left == right:
            continue
        return -1 if left < right else 1
    if len(a) == len(b):
        return 0
    longer = a if len(a) > len(b) else b
    tail = longer[min(len(a), len(b))]
    longer_is_older = tail[0] == 1
    if len(a) > len(b):
        return -1 if longer_is_older else 1
    return 1 if longer_is_older else -1


def in_range(version: str, comparators: list[tuple[str, str]]) -> bool:
    """Whether a version satisfies every comparator."""
    if not comparators:
        return False
    key = _key(version)
    for op, bound in comparators:
        order = _compare(key, _key(bound))
        if op == ">=" and order < 0:
            return False
        if op == "<=" and order > 0:
            return False
        if op == ">" and order <= 0:
            return False
        if op == "<" and order >= 0:
            return False
        if op in ("=", "==") and order != 0:
            return False
    return True


@dataclass
class UnfixedProduct:
    advisory_id: str
    ecosystem: str
    package: str
    range_text: str
    severity: str
    # True when another range in the same advisory does name a patched version.
    # That means the maintainers patched the current line and declined to backport
    # to an older one, which is a support decision rather than an open defect.
    backport_gap: bool = False
    # True when the advisory names the last affected version. An open-ended range
    # says "from here on, as far as we know", which is a weaker claim.
    known_extent: bool = False
    latest: str = ""
    latest_note: str = ""
    # True only when a registry answered AND the latest release is inside the
    # range. A silent registry is not a verified claim.
    verified: bool = False


_MIRROR = re.compile(r"^\s*(?:duplicate|mirror|re-?issued)\b", re.I)


def is_mirror(advisory: Advisory) -> bool:
    """A duplicate advisory carries no fix metadata of its own.

    GHSAs can exist only to point at another advisory. Their first_patched field is
    empty because the original holds it, not because no patch exists -- mistune was
    reported here as unfixed while its real advisory had shipped a fix in 3.3.0.
    """
    return bool(_MIRROR.search(advisory.summary or ""))


def unfixed_products(advisory: Advisory) -> list[UnfixedProduct]:
    """Products the advisory says are affected with no patched release."""
    if is_mirror(advisory):
        return []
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
                known_extent=bool(product.get("last_affected")),
            )
        )
    return out


def confirm_with_registry(
    products: list[UnfixedProduct],
    registry,
    limit: int = 40,
) -> list[UnfixedProduct]:
    """Check each claim against the package's current release.

    The advisory field says the record has no patched version. Only the registry
    says whether the package people install today is still inside the vulnerable
    range. A claim that the latest release is outside the range is withdrawn.
    """
    kept: list[UnfixedProduct] = []
    seen: set[tuple[str, str]] = set()
    for product in products:
        key = (product.ecosystem, product.package)
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > limit:
            break
        release = registry.latest(product.ecosystem, product.package)
        if not release.known:
            product.latest_note = release.error or "registry did not answer"
            product.verified = False
            kept.append(product)
            continue
        product.latest = release.version
        comparators = parse_range(product.range_text)
        if not in_range(release.version, comparators):
            # The current release is outside the vulnerable range, so the package
            # is patched in practice whatever the advisory bookkeeping says.
            continue
        product.latest_note = "latest release is still inside the vulnerable range"
        product.verified = True
        kept.append(product)
    return kept


def collect(advisories: list[Advisory]) -> list[UnfixedProduct]:
    """Every unfixed product across a corpus, worst severity first."""
    out: list[UnfixedProduct] = []
    for advisory in advisories:
        found = unfixed_products(advisory)
        if found:
            patched_elsewhere = any(
                p.get("first_patched")
                for p in (advisory.products or [])
                if isinstance(p, dict)
            )
            for product in found:
                product.backport_gap = patched_elsewhere
        out.extend(found)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda p: (order.get(p.severity, 9), p.advisory_id))
    return out
