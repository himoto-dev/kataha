"""Check a vendor's claim that a version carries the fix.

An advisory says two things that can be checked against each other:

* here is the commit that fixes it
* here is the first version that carries the fix

If the named version's tag does not contain the named commit, one of those two
statements is wrong. Either users were told they are patched while they are not, or
the fix landed somewhere the advisory does not describe. Both are worth knowing, and
neither is visible from the advisory alone.

This is the one question the advisory data can answer and that nobody appears to
ask: not "is it patched" but "is the patch where the advisory says it is".
"""

from __future__ import annotations

from dataclasses import dataclass

from kataha.core.models import Advisory
from kataha.util.git import Repo


@dataclass
class ClaimCheck:
    advisory_id: str
    repo: str
    fix_commit: str
    claimed_version: str
    tag: str
    verdict: str           # in_tag | not_in_tag | no_such_tag | unknown
    detail: str

    @property
    def is_discrepancy(self) -> bool:
        return self.verdict == "not_in_tag"


def tag_candidates(version: str) -> list[str]:
    """Tag spellings projects use for a version.

    Every one of these appears in the wild for the same release, so trying the
    plausible spellings is cheaper than guessing a convention and being wrong.
    """
    v = (version or "").strip()
    if not v:
        return []
    out = [v, "v" + v]
    # Monorepos tag as package@version, package-vversion, or @scope/pkg@version.
    if "/" in v:
        last = v.rsplit("/", 1)[-1]
        out.extend([last, "v" + last])
    if "@" in v:
        last = v.rsplit("@", 1)[-1]
        out.extend([last, "v" + last])
    # Release branches sometimes spell it release-1.2.3 or 1.2.3-release.
    out.extend([v + "-release", "release-" + v])
    return list(dict.fromkeys(out))


def check(advisory: Advisory, repo: Repo, claimed_version: str) -> ClaimCheck | None:
    """Compare the advisory's claim with what the repository's tags contain."""
    commits = [f for f in (advisory.fix_commits or []) if f.sha]
    if not commits:
        return None
    sha = commits[0].sha
    repo_name = commits[0].repo or ""

    existing = set(repo.tags() or [])
    tag = ""
    for candidate in tag_candidates(claimed_version):
        if candidate in existing:
            tag = candidate
            break
    if not tag:
        return ClaimCheck(
            advisory_id=advisory.ident,
            repo=repo_name,
            fix_commit=sha,
            claimed_version=claimed_version,
            tag="",
            verdict="no_such_tag",
            detail=(
                "no tag matches the claimed first patched version "
                f"({', '.join(tag_candidates(claimed_version))}); either the version "
                "was never tagged or the project tags differently"
            ),
        )

    # An advisory lists one commit per maintained line, not one commit. Pairing the
    # first commit with the first product manufactured two discrepancies in Echo:
    # the v5 fix was compared against the v4 tag. The claim holds if *any* listed
    # commit is in the release; it fails only when none of them is.
    shas = [f.sha for f in commits]
    present = [s for s in shas if repo.has_commit(s)]
    for candidate in present:
        if repo.is_ancestor(candidate, tag):
            return ClaimCheck(
                advisory_id=advisory.ident,
                repo=repo_name,
                fix_commit=candidate,
                claimed_version=claimed_version,
                tag=tag,
                verdict="in_tag",
                detail=f"{candidate[:12]} is an ancestor of {tag}: the claim holds",
            )

    if not present:
        return ClaimCheck(
            advisory_id=advisory.ident,
            repo=repo_name,
            fix_commit=shas[0],
            claimed_version=claimed_version,
            tag=tag,
            verdict="unknown",
            detail=(
                "none of the listed commits exist in this checkout, so nothing can "
                "be said about where the fix landed"
            ),
        )

    # The listed commits are not necessarily the whole set. fast-uri backported the
    # 2.x fix in a separate commit with the same subject that the advisory never
    # names, so "no listed commit is in the tag" said nothing about the tag. Look
    # for a commit with the same subject on the tag's own history before calling
    # this a discrepancy.
    subjects = {_subject(repo, sha) for sha in present}
    subjects.discard("")
    for candidate in repo.subjects_in(tag, limit=4000):
        sha, subject = candidate
        if subject and subject in subjects:
            return ClaimCheck(
                advisory_id=advisory.ident,
                repo=repo_name,
                fix_commit=sha,
                claimed_version=claimed_version,
                tag=tag,
                verdict="equivalent_commit",
                detail=(
                    f"{tag} carries a commit with the same subject ({subject[:60]!r}) "
                    f"as the listed fix, so the release is patched even though the "
                    f"named commit is not in it"
                ),
            )

    return ClaimCheck(
        advisory_id=advisory.ident,
        repo=repo_name,
        fix_commit=present[0],
        claimed_version=claimed_version,
        tag=tag,
        verdict="not_in_tag",
        detail=(
            f"the advisory says {claimed_version} carries the fix, but none of "
            f"{len(present)} listed commit(s) is an ancestor of {tag}, and no commit "
            f"with the same subject appears in that tag"
        ),
    )


def _subject(repo: Repo, sha: str) -> str:
    """First line of a commit message, empty when unavailable.

    The earlier version passed "sha -1" as a single argument to git log, which git
    cannot parse, so every subject came back empty and the equivalent-commit check
    silently never matched anything.
    """
    for _short, subject in repo.subjects_in(sha, limit=1):
        return subject
    return ""
