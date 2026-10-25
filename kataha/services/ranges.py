"""Measure an advisory's affected range from the repository, not from prose.

Advisory text says "versions before X are affected", which is a claim written by a
person. The repository can answer the same question with evidence: does the fix
commit appear on a release tag, and which one came first?

The distinction that matters to a researcher deciding where to look:

* the fix is on a release tag -- the range ends there, so only older versions are
  live, and they are increasingly uninteresting
* the fix is on no tag at all -- every published version still carries the defect

Only the second category is worth reporting, and this is the measurement that says
which category an advisory is in.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kataha.core.models import Advisory
from kataha.util.git import Repo, range_for_fix


@dataclass
class RangeFinding:
    advisory_id: str
    repo: str
    fix_commit: str
    fixed_in: str | None
    unreleased: bool
    evidence: str
    unknown: bool = False


@dataclass
class RangeStats:
    advisories: int = 0
    with_fix_commit: int = 0
    checked: int = 0
    unreleased: int = 0
    released: int = 0
    unreadable: int = 0
    unknown: int = 0
    notes: list[str] = field(default_factory=list)


def fix_commits_of(advisory: Advisory) -> list[str]:
    """Short SHAs named by an advisory's fix-commit entries."""
    out: list[str] = []
    for fix in advisory.fix_commits or []:
        sha = (fix.sha or "").strip()
        if sha and sha not in out:
            out.append(sha)
    return out


def check_advisory(advisory: Advisory, repo: Repo) -> RangeFinding | None:
    """Ask the repository where this advisory's fix landed."""
    shas = fix_commits_of(advisory)
    if not shas:
        return None
    verdict = range_for_fix(repo, shas[0])
    return RangeFinding(
        advisory_id=advisory.ident,
        repo=repo.path,
        fix_commit=shas[0],
        fixed_in=verdict.fixed_in,
        unreleased=verdict.unreleased,
        evidence=verdict.evidence,
        unknown=verdict.unknown,
    )


def measure(advisories: list[Advisory], repos: dict[str, Repo]) -> tuple[list[RangeFinding], RangeStats]:
    """Measure every advisory whose repository is available locally."""
    stats = RangeStats(advisories=len(advisories))
    out: list[RangeFinding] = []
    for advisory in advisories:
        shas = fix_commits_of(advisory)
        if not shas:
            continue
        stats.with_fix_commit += 1
        repo = _repo_for(advisory, repos)
        if repo is None:
            stats.unreadable += 1
            stats.notes.append(f"{advisory.ident}: no local checkout for its repository")
            continue
        finding = check_advisory(advisory, repo)
        if finding is None:
            continue
        stats.checked += 1
        if finding.unknown:
            stats.unknown += 1
            stats.notes.append(f"{advisory.ident}: git could not answer for {finding.fix_commit[:12]}")
            continue
        if finding.unreleased:
            stats.unreleased += 1
        else:
            stats.released += 1
        out.append(finding)
    return out, stats


def _repo_for(advisory: Advisory, repos: dict[str, Repo]) -> Repo | None:
    """Match a local checkout to the repository the advisory's fix commit names.

    Comparing the key against the CVE identifier was wrong: identifiers never
    contain a project name, so no advisory ever matched and every measurement fell
    through to "no local checkout".
    """
    keys = {(fix.repo or "").lower() for fix in advisory.fix_commits or []}
    for key, repo in repos.items():
        if not key or key == "*":
            continue
        low = key.lower()
        if any(low in name or name.endswith(low) for name in keys if name):
            return repo
    return repos.get("*")


def unreleased_first(findings: list[RangeFinding]) -> list[RangeFinding]:
    """Unfixed-on-every-tag findings first: those are the live ones."""
    return sorted(findings, key=lambda f: (not f.unreleased, f.advisory_id))
