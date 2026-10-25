"""Git helpers for version-range evidence.

Every claim about "this affects versions X through Y" has to be derived, not
guessed, so these wrappers return exactly what the repository says and never
infer. A missing answer is reported as missing; an empty tag list means the fix
is unreleased, which is a finding in itself.
"""

from __future__ import annotations

from dataclasses import dataclass

from kataha.util.proc import Result, run


@dataclass
class Repo:
    path: str

    def _git(self, *args: str, timeout: float = 120.0) -> Result:
        return run(["git", "-C", self.path, *args], timeout=timeout)

    def head(self, ref: str = "HEAD") -> str:
        return self._git("rev-parse", ref).stdout.strip()

    def changed_files(self, sha: str) -> list[str]:
        """Files a commit touched. This is the payload: a fix names the files
        that were considered, and the ones it did not name are the hypothesis."""
        out = self._git("show", "--pretty=format:", "--name-only", sha).stdout
        return [line.strip() for line in out.splitlines() if line.strip()]

    def diff(self, sha: str) -> str:
        return self._git("show", "--pretty=format:", sha).stdout

    def tags_containing(self, sha: str) -> list[str] | None:
        """Tags whose history includes the commit, or None if git could not answer.

        The distinction is the whole point. An empty list means the commit is on no
        release tag, which is a finding: every published version still carries the
        defect. None means the question was never answered -- wrong path, missing
        object -- and reporting that as "no release tag" turns a broken lookup into
        a false claim that every version is affected.
        """
        result = self._git("tag", "--contains", sha)
        if not result.ok:
            return None
        return [t.strip() for t in result.stdout.splitlines() if t.strip()]

    def tags(self) -> list[str] | None:
        """Every tag, or None when git could not answer."""
        result = self._git("tag", "--list")
        if not result.ok:
            return None
        return [t.strip() for t in result.stdout.splitlines() if t.strip()]

    def has_commit(self, sha: str) -> bool:
        """Whether the object exists locally, so a failure is not read as absence."""
        return self._git("cat-file", "-e", sha + "^{commit}").ok

    def is_ancestor(self, sha: str, ref: str) -> bool:
        return self._git("merge-base", "--is-ancestor", sha, ref).ok

    def first_tag_containing(self, sha: str) -> str | None:
        tags = self.tags_containing(sha)
        if not tags:
            return None
        result = run(
            ["git", "-C", self.path, "tag", "--contains", sha, "--sort=creatordate"],
            timeout=120.0,
        )
        ordered = [t.strip() for t in result.stdout.splitlines() if t.strip()]
        return ordered[0] if ordered else tags[0]

    def subjects_in(self, ref: str, limit: int = 2000) -> list[tuple[str, str]]:
        """(sha, subject) pairs reachable from a ref, newest first."""
        result = self._git("log", f"-{limit}", "--format=%h|%s", ref)
        if not result.ok:
            return []
        out: list[tuple[str, str]] = []
        for line in result.stdout.splitlines():
            if "|" not in line:
                continue
            sha, subject = line.split("|", 1)
            out.append((sha.strip(), subject.strip()))
        return out

    def log(self, *args: str, limit: int = 50) -> list[str]:
        out = self._git("log", f"-{limit}", "--format=%h|%ad|%s", "--date=short", *args).stdout
        return [line for line in out.splitlines() if line]


@dataclass
class RangeVerdict:
    """What the repository says about where a fix landed."""

    fixed_in: str | None
    unreleased: bool
    evidence: str
    # True when git could not answer. Never conflate this with "no release tag".
    unknown: bool = False
    # True when the only evidence is that no tag *contains* the commit. A commit
    # rewritten on merge (rebase, squash, a revert applied under a new message)
    # leaves the original hash on no ref while the change ships normally: tokio
    # 1.54.1 carries the revert's effect and none of its commit. So this verdict
    # needs a content check before anyone reports it.
    needs_content_check: bool = False


def range_for_fix(repo: Repo, sha: str) -> RangeVerdict:
    """Determine whether a fix is released and, if so, from which tag."""
    tags = repo.tags_containing(sha)
    if tags is None:
        return RangeVerdict(
            fixed_in=None,
            unreleased=False,
            evidence=(
                "git tag --contains could not be answered for this commit: wrong "
                "repository path or missing object, so no range claim is possible"
            ),
            unknown=True,
        )
    if not tags:
        # A squash-merged pull request leaves the original commit in no branch at
        # all: the change ships under a different hash. Before calling a fix
        # unreleased, look for a commit with the same subject reachable from a tag.
        subject = _subject(repo, sha)
        if subject:
            for tag in (repo.tags() or [])[:400]:
                for candidate, candidate_subject in repo.subjects_in(tag, limit=3000):
                    if candidate_subject and candidate_subject == subject:
                        return RangeVerdict(
                            fixed_in=tag,
                            unreleased=False,
                            evidence=(
                                f"{sha} is on no tag, but {tag} carries a commit with the "
                                f"same subject ({subject[:50]!r}), so the change shipped "
                                f"under a different hash"
                            ),
                        )
        return RangeVerdict(
            fixed_in=None,
            unreleased=True,
            evidence=(
                f"git tag --contains {sha} returned nothing and no tag carries a commit "
                f"with the same subject. That is a lead, not a conclusion: a rewritten "
                f"commit leaves the old hash on no ref while the change ships, so the "
                f"released code has to be checked before this is reported"
            ),
            needs_content_check=True,
        )
    first = repo.first_tag_containing(sha)
    return RangeVerdict(
        fixed_in=first,
        unreleased=False,
        evidence=f"git tag --contains {sha} -> first release {first} ({len(tags)} tags)",
    )

def _subject(repo, sha):
    """First line of a commit message, empty when unavailable."""
    for _short, subject in repo.subjects_in(sha, limit=1):
        return subject
    return ""
