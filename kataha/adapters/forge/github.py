"""Commit patches from GitHub, cached on disk.

The public API allows 60 requests an hour without a token, which is fewer than one
sweep needs. Caching turns the second run of the same sweep into zero requests and
makes the result reproducible after the network is gone.
"""

from __future__ import annotations

from kataha.core.errors import AdapterError
from kataha.util.cache import HttpCache

BASE = "https://api.github.com/repos"

# A single process-level probe. The public API allows 60 requests an hour; once it
# is spent, every further call 403s and the HTTP cache retries with sleeps, which
# turned a 40-item sweep into a hang. One probe answers the question for the run.
_RATE_STATE: dict[str, tuple[bool, float]] = {}


def _rate_ok(timeout: float = 10.0) -> tuple[bool, float]:
    """(has_budget, seconds_until_reset), cached for the process."""
    import json as _json
    import time as _time
    import urllib.error as _err
    import urllib.request as _req

    cached = _RATE_STATE.get("core")
    if cached is not None and cached[0]:
        return cached
    try:
        request = _req.Request(
            "https://api.github.com/rate_limit",
            headers={"User-Agent": "kataha/0.1", "Accept": "application/vnd.github+json"},
        )
        with _req.urlopen(request, timeout=timeout) as resp:
            data = _json.loads(resp.read().decode("utf-8", "replace"))
        core = (data.get("resources") or {}).get("core") or {}
        remaining = int(core.get("remaining") or 0)
        reset_in = max(0.0, float(core.get("reset") or 0) - _time.time())
    except Exception:
        return True, 0.0
    state = (remaining > 0, reset_in)
    _RATE_STATE["core"] = state
    return state


class GitHubForge:
    def __init__(self, cache: HttpCache | None = None, token: str | None = None,
                 offline: bool = False) -> None:
        self.cache = cache or HttpCache(ttl=86400, user_agent="kataha/0.1")
        self.token = token
        # Offline means "use what earlier runs already fetched". A sweep over a
        # corpus whose patches are cached should not need the network at all, and
        # should not spend a 60-request hour re-reading what is on disk.
        self.offline = offline

    def commit_patch(self, repo: str, sha: str, offline: bool = False) -> str:
        """The unified diff of one commit, concatenated across files."""
        if not repo or "/" not in repo or not sha:
            raise AdapterError("commit_patch needs owner/name and a sha")
        ok, reset_in = (_rate_ok() if not self.offline else (True, 0.0))
        if not ok:
            raise AdapterError(
                "github rate limit exhausted; resets in " + str(int(reset_in)) + "s"
            )
        url = self.cache.build(BASE + "/" + repo + "/commits/" + sha)
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        payload = self.cache.get_json(url, offline=offline or self.offline, headers=headers)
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
