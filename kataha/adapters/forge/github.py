"""Commit patches from GitHub, cached on disk.

The public API allows 60 requests an hour without a token, which is fewer than one
sweep needs. Caching turns the second run of the same sweep into zero requests and
makes the result reproducible after the network is gone.
"""

from __future__ import annotations

from kataha.core.errors import AdapterError
from kataha.util.cache import HttpCache

BASE = "https://api.github.com/repos"


class GitHubForge:
    def __init__(self, cache: HttpCache | None = None, token: str | None = None) -> None:
        self.cache = cache or HttpCache(ttl=86400, user_agent="kataha/0.1")
        self.token = token

    def commit_patch(self, repo: str, sha: str, offline: bool = False) -> str:
        """The unified diff of one commit, concatenated across files."""
        if not repo or "/" not in repo or not sha:
            raise AdapterError("commit_patch needs owner/name and a sha")
        url = self.cache.build(BASE + "/" + repo + "/commits/" + sha)
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        payload = self.cache.get_json(url, offline=offline, headers=headers)
        files = (payload or {}).get("files") or []
        # Only files that carry a patch: a binary file reports a filename and
        # no patch, and joining its empty string leaves a stray blank line.
        chunks = [str(f.get("patch")) for f in files
                  if isinstance(f, dict) and f.get("patch")]
        return "\n".join(chunks)

    def changed_files(self, repo: str, sha: str, offline: bool = False) -> list[str]:
        url = self.cache.build(BASE + "/" + repo + "/commits/" + sha)
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        payload = self.cache.get_json(url, offline=offline, headers=headers)
        return [str(f.get("filename") or "") for f in (payload or {}).get("files") or []
                if isinstance(f, dict)]
