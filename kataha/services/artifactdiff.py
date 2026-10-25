"""Compare two published releases to see whether a change landed.

Looking for identifiers in one tarball cannot distinguish "the fix is here" from
"the word is everywhere": setuptools matched 258 of 519 files on a single needle.
Comparing the claimed-fixed release with its immediate predecessor removes the
guesswork, because a name that appears in both says nothing, while a name that
appears only in the newer one is evidence the change arrived with it.

The four outcomes are all informative:

    landed     in V, not in P   the change is in the release
    missing    in neither       the release does not carry it
    generic    in both          the needle cannot answer this question
    regressed  in P, not in V   the release removed something the older one had
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from kataha.services.artifact import check_package


@dataclass
class DiffCheck:
    package: str
    version: str
    previous: str
    verdict: str
    needles: list[str] = field(default_factory=list)
    in_new: list[str] = field(default_factory=list)
    in_old: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def is_discrepancy(self) -> bool:
        return self.verdict == "missing"


def compare(ecosystem, package, version, previous, needles, workdir, paths=None):
    """Decide whether the change identified by needles is in version."""
    result = DiffCheck(package=package, version=version, previous=previous,
                       verdict="unknown", needles=list(needles))
    if not needles:
        result.error = "no identifiers supplied"
        return result

    newer = check_package(ecosystem, package, version, needles, workdir, paths=paths)
    older = check_package(ecosystem, package, previous, needles, workdir, paths=paths)
    if newer.error or older.error:
        result.error = newer.error or older.error
        return result

    result.in_new = list(newer.matched)
    result.in_old = list(older.matched)

    only_new = [n for n in result.in_new if n not in result.in_old]
    only_old = [n for n in result.in_old if n not in result.in_new]
    both = [n for n in result.in_new if n in result.in_old]

    if only_new:
        result.verdict = "landed"
    elif only_old:
        result.verdict = "regressed"
    elif both:
        result.verdict = "generic"
    else:
        result.verdict = "missing"
    return result


def previous_version(versions, version):
    """The release immediately before version in a sorted version list."""
    ordered = sorted(versions, key=_key)
    try:
        idx = ordered.index(version)
    except ValueError:
        return None
    return ordered[idx - 1] if idx > 0 else None


def _key(version):
    parts = []
    for chunk in (version or "").lstrip("v").split("."):
        head = ""
        for ch in chunk:
            if ch.isdigit():
                head += ch
            else:
                break
        if head:
            parts.append((0, int(head)))
        else:
            parts.append((1, chunk))
    return tuple(parts)
