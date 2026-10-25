"""Compare two published releases to see whether a change landed.

Looking for identifiers in one tarball cannot distinguish "the fix is here" from
"the word is everywhere": setuptools matched 258 of 519 files on a single needle.
Comparing the claimed-fixed release with its immediate predecessor removes the
guesswork.

A fix has two halves and either one is evidence. Substituting an insecure call for a
safe one leaves an added line to find; deleting the insecure block leaves nothing to
look for, and only the absence of the removed lines says the change arrived. Checking
one half reported a deletion-style fix as missing, which is what happened to the
OpenSearch geoip plugin.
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
    removal_style: bool = False

    @property
    def is_discrepancy(self) -> bool:
        return self.verdict == "missing"


def compare(ecosystem, package, version, previous, needles, workdir, paths=None, removed=None):
    """Decide whether the change is in version, from either half of the diff."""
    added_needles = list(needles or [])
    removed_needles = list(removed or [])
    result = DiffCheck(package=package, version=version, previous=previous,
                       verdict="unknown", needles=added_needles + removed_needles)
    if not added_needles and not removed_needles:
        result.error = "no identifiers supplied"
        return result

    combined = added_needles + removed_needles
    newer = check_package(ecosystem, package, version, combined, workdir, paths=paths)
    older = check_package(ecosystem, package, previous, combined, workdir, paths=paths)
    if newer.error or older.error:
        result.error = newer.error or older.error
        return result
    if newer.path_filtered and newer.path_hits == 0:
        result.error = (
            "the changed files are not in the published package, so the release "
            "cannot be judged from the artifact"
        )
        return result

    result.in_new = list(newer.matched)
    result.in_old = list(older.matched)

    added_landed = [n for n in added_needles if n in result.in_new and n not in result.in_old]
    removed_landed = [n for n in removed_needles if n in result.in_old and n not in result.in_new]

    if added_landed or removed_landed:
        result.verdict = "landed"
        result.removal_style = bool(removed_landed and not added_landed)
        return result


    shared = [n for n in result.in_new if n in result.in_old]
    if shared:
        result.verdict = "generic"
        return result

    # A diff says "the old release had these lines and the new one has those". If
    # the lines it claims to remove are not in the old artifact either, then the
    # diff and the artifact are not describing the same code -- the module may have
    # moved to a shared library, or the sources jar may ship a different revision.
    # Concluding "the fix is missing" from that is a claim the evidence cannot carry.
    if added_needles and removed_needles:
        removed_in_old = [n for n in removed_needles if n in result.in_old]
        if not removed_in_old:
            result.verdict = "unknown"
            result.error = (
                "neither the added nor the removed lines appear in the previous "
                "release, so this artifact is not the code the diff describes"
            )
            return result

    if removed_needles and all(n not in result.in_old for n in removed_needles) and not added_needles:
        # The lines the fix deleted were never in the old release either, so this
        # diff and this release are not talking about the same code.
        result.verdict = "generic"
        return result

    result.verdict = "missing"
    return result


def previous_version(versions, version):
    """The release immediately before version in a sorted version list.

    Matching is on the normalised form, because registries disagree about the
    prefix: the Go proxy reports v4.16.1 while an advisory writes 4.16.1, and an
    exact match found nothing, which looked like "no previous release exists".
    """
    ordered = sorted(versions, key=_key)
    wanted = _normalise(version)
    for idx, candidate in enumerate(ordered):
        if _normalise(candidate) == wanted:
            return ordered[idx - 1] if idx > 0 else None
    return None


def _normalise(version):
    text = (version or "").strip()
    return text[1:] if text[:1] in ("v", "V") else text


def _key(version):
    parts = []
    text = (version or "").lstrip("v")
    for chunk in text.split("."):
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
