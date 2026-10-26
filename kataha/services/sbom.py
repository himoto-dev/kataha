"""Match a shipped dependency inventory against the advisory corpus.

A source map names every library it bundles, often with an exact version, which
is a software bill of materials for a web front end. A CVE corpus keyed by npm
package and version range is the other half. Together they answer a question
neither answers alone: which known-vulnerable libraries this host ships today,
with no credentials and one request.

The matching is deliberately conservative. A range that cannot be parsed is
reported as unmatched rather than assumed safe.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# pnpm stores the version in the path: node_modules/.pnpm/@scope+name@1.2.3/...
_PNPM = re.compile(
    r"node_modules/[\.]pnpm/(?:@([a-z0-9._-]+)[+])?([a-z0-9._-]+)@([0-9]+[.][0-9][^/_]*)"
)
# npm and yarn keep node_modules/<name>/ but usually drop the version.
_PLAIN = re.compile(r"node_modules/(@?[a-z0-9._-]+(?:/[a-z0-9._-]+)?)/")

_RANGE = re.compile(r"^[ \t]*([<>=^~]+)?[ \t]*([0-9]+(?:[.][0-9]+)*)")


@dataclass(frozen=True)
class Package:
    name: str
    version: str


def _clean_version(raw: str) -> str:
    """1.2.3_beta and 1.2.3(react@18) both mean 1.2.3 for matching purposes."""
    text = re.split(r"[_()\s]", raw, maxsplit=1)[0]
    return text.strip().strip(".")


def inventory(sources: list[str]) -> list[Package]:
    """Every package whose version the map states outright."""
    found: dict[str, set[str]] = {}
    for src in sources:
        for match in _PNPM.finditer(src or ""):
            scope, name, version = match.group(1), match.group(2), match.group(3)
            # pnpm writes the scope as "@scope+name"; the corpus writes the
            # package as "@scope/name". Dropping the @ produced
            # "amplitude/analytics-core", which can never equal
            # "@amplitude/analytics-core", so a perfect match reported zero overlap.
            full = ("@" + scope + "/" + name) if scope else name
            found.setdefault(full, set()).add(_clean_version(version))
    out: list[Package] = []
    for name, versions in found.items():
        for version in sorted(versions):
            out.append(Package(name=name, version=version))
    return sorted(out, key=lambda p: (p.name, p.version))


def unversioned(sources: list[str]) -> list[str]:
    """Packages the map names without a version, kept so absence is visible."""
    named = set()
    for src in sources:
        for match in _PLAIN.finditer(src or ""):
            named.add(match.group(1))
    return sorted(named)


def _parse_version(text: str):
    match = _RANGE.match(text or "")
    if not match:
        return None
    parts = match.group(2).split(".")
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def in_range(version: str, expression: str):
    """True, False, or None when the range cannot be read.

    The three states matter. Returning False for an unreadable expression would
    report a vulnerable package as clean.
    """
    current = _parse_version(version)
    if current is None:
        return None
    expression = (expression or "").strip()
    if not expression or expression == "*":
        return None
    checks = []
    for clause in expression.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = re.match(r"^(>=|<=|>|<|==|=|\^|~)?[ \t]*([0-9][0-9A-Za-z.\-]*)", clause)
        if not match:
            return None
        operator = match.group(1) or "=="
        target = _parse_version(match.group(2))
        if target is None:
            return None
        checks.append((operator, target))
    if not checks:
        return None

    length = max(len(t) for _op, t in checks + [("==", current)])
    def pad(value):
        return tuple(list(value) + [0] * (length - len(value)))

    here = pad(current)
    for operator, target in checks:
        there = pad(target)
        if operator == ">=" and not here >= there:
            return False
        if operator == ">" and not here > there:
            return False
        if operator == "<=" and not here <= there:
            return False
        if operator == "<" and not here < there:
            return False
        if operator in ("==", "=") and not here == there:
            return False
        if operator in ("^", "~") and not here >= there:
            return False
    return True


def match(packages: list[Package], advisories) -> list[dict]:
    """Advisories that cover a shipped package version."""
    by_product: dict[str, list] = {}
    for advisory in advisories:
        for product in advisory.products or []:
            name = str((product or {}).get("product") or "")
            if name:
                by_product.setdefault(name.lower(), []).append((advisory, product))

    hits = []
    for package in packages:
        for advisory, product in by_product.get(package.name.lower(), []):
            verdict = in_range(package.version, str((product or {}).get("version") or ""))
            if verdict is not True:
                continue
            hits.append(
                {
                    "package": package.name,
                    "version": package.version,
                    "ident": advisory.ident,
                    "severity": getattr(advisory, "severity", ""),
                    "range": str(product.get("version")),
                    "first_patched": str(product.get("first_patched") or ""),
                    "summary": (advisory.summary or "")[:180],
                }
            )
    return hits
