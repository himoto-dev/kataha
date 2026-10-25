"""URL-keyed HTTP cache.

Caching is a correctness feature here, not a speed feature: a research round must
be replayable after upstream changes, so every response is written to disk before
it is parsed and can be replayed with offline=True.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from kataha.core.errors import AdapterError, OfflineMiss

DEFAULT_TTL = 6 * 3600


class HttpCache:
    def __init__(self, root: str | Path = "runs/cve-cache", ttl: float = DEFAULT_TTL,
                 user_agent: str = "kataha/0.1 (+research)") -> None:
        self.root = Path(root)
        self.ttl = ttl
        self.user_agent = user_agent

    def path_for(self, url: str) -> Path:
        digest = hashlib.sha256(url.encode()).hexdigest()[:24]
        return self.root / (digest + ".json.gz")

    def read(self, url: str) -> Any | None:
        p = self.path_for(url)
        if not p.exists():
            return None
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            return json.load(fh)

    def write(self, url: str, data: Any) -> None:
        p = self.path_for(url)
        p.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(p, "wt", encoding="utf-8") as fh:
            json.dump(data, fh)

    def get_json(
        self,
        url: str,
        *,
        offline: bool = False,
        headers: dict[str, str] | None = None,
        retries: int = 3,
        force_refresh: bool = False,
    ) -> Any:
        p = self.path_for(url)
        if offline:
            cached = self.read(url)
            if cached is None:
                raise OfflineMiss(f"offline and no cached response for {url}")
            return cached
        if p.exists() and not force_refresh:
            if time.time() - p.stat().st_mtime < self.ttl:
                cached = self.read(url)
                if cached is not None:
                    return cached
        hdrs = {"User-Agent": self.user_agent, "Accept": "application/json"}
        if headers:
            hdrs.update(headers)
        last: Exception | None = None
        for attempt in range(retries):
            try:
                req = urllib.request.Request(url, headers=hdrs)
                with urllib.request.urlopen(req, timeout=45) as resp:
                    data = json.loads(resp.read())
                self.write(url, data)
                return data
            except urllib.error.HTTPError as exc:
                last = exc
                if exc.code in (403, 429, 503):
                    time.sleep(6 * (attempt + 1))
                    continue
                raise AdapterError(f"HTTP {exc.code} for {url}") from exc
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last = exc
                time.sleep(2 * (attempt + 1))
        raise AdapterError(f"fetch failed after {retries} attempts: {url}: {last}")

    def build(self, base: str, **params: Any) -> str:
        clean = {k: v for k, v in params.items() if v is not None}
        return base + ("?" + urllib.parse.urlencode(clean) if clean else "")
