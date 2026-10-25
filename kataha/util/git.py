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

    def tags_containing(self, sha: str) -> list[str]:
        """Tags whose history includes the commit.

        Empty means the commit is on no release tag -- either trunk-only or a
        version that has not shipped. Both matter: they are the cases where the
        defect is still live in every release.
        """
        out = self._git("tag", "--contains", sha).stdout
        return [t.strip() for t in out.splitlines() if t.strip()]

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

    def log(self, *args: str, limit: int = 50) -> list[str]:
        out = self._git("log", f"-{limit}", "--format=%h|%ad|%s", "--date=short", *args).stdout
        return [line for line in out.splitlines() if line]


@dataclass
class RangeVerdict:
    """What the repository says about where a fix landed."""

    fixed_in: str | None
    unreleased: bool
    evidence: str


def range_for_fix(repo: Repo, sha: str) -> RangeVerdict:
    """Determine whether a fix is released and, if so, from which tag."""
    tags = repo.tags_containing(sha)
    if not tags:
        return RangeVerdict(
            fixed_in=None,
            unreleased=True,
            evidence=(
                f"git tag --contains {sha} returned nothing: the fix is on no "
                f"release tag, so every published version still carries the defect"
            ),
        )
    first = repo.first_tag_containing(sha)
    return RangeVerdict(
        fixed_in=first,
        unreleased=False,
        evidence=f"git tag --contains {sha} -> first release {first} ({len(tags)} tags)",
    )
