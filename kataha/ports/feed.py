"""Advisory feed port: where CVEs come from."""

from __future__ import annotations

from typing import Iterator, Protocol

from kataha.core.models import Advisory


class AdvisoryFeed(Protocol):
    """A source of advisories.

    `offline` is part of the contract rather than an adapter detail: a round must
    be replayable after the upstream changes, so offline is a first-class mode
    that replays cached responses or raises OfflineMiss.
    """

    name: str

    def iter_advisories(
        self,
        keyword: str | None = None,
        cpe: str | None = None,
        limit: int | None = None,
        offline: bool = False,
    ) -> Iterator[Advisory]: ...


class CommitReader(Protocol):
    """Reads a repository so a fix commit can be turned into sibling candidates."""

    def clone_or_fetch(self, repo: str, offline: bool = False) -> str:
        """Return a local path holding the repository."""
        ...

    def changed_files(self, repo_path: str, sha: str) -> list[str]: ...

    def diff(self, repo_path: str, sha: str) -> str: ...

    def tags_containing(self, repo_path: str, sha: str) -> list[str]:
        """Tags whose history includes the commit. Empty means unreleased."""
        ...

    def is_ancestor(self, repo_path: str, sha: str, ref: str) -> bool: ...

    def head(self, repo_path: str, ref: str = "HEAD") -> str: ...
