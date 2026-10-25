"""GitHub Advisory Database feed.

Carries what NVD often lacks: the affected package range and, sometimes, the fix
commit URL. That makes GHSA the better first stop for ecosystem-scoped hunting.
"""

from __future__ import annotations

import re
import time
from typing import Iterator

from kataha.core.models import Advisory, FixCommit, Severity
from kataha.adapters.feeds.nvd import severity_from
from kataha.util.cache import HttpCache

BASE = "https://api.github.com/advisories"
MAX_PER_PAGE = 100

_COMMIT_RX = re.compile(
    r"^https?://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})"
)


class GhsaFeed:
    """AdvisoryFeed for the GitHub Advisory Database."""

    name = "ghsa"

    def __init__(self, cache: HttpCache | None = None, token: str | None = None) -> None:
        self.cache = cache or HttpCache(user_agent="kataha/0.1")
        self.token = token

    def iter_advisories(
        self,
        keyword: str | None = None,
        cpe: str | None = None,
        limit: int | None = None,
        offline: bool = False,
        ecosystem: str | None = None,
        severity: str | None = None,
    ) -> Iterator[Advisory]:
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        per_page = min(limit or MAX_PER_PAGE, MAX_PER_PAGE)
        page = 1
        emitted = 0
        needle = (keyword or "").lower()
        while True:
            url = self.cache.build(
                BASE, per_page=per_page, page=page, ecosystem=ecosystem, severity=severity
            )
            payload = self.cache.get_json(url, offline=offline, headers=headers)
            if not isinstance(payload, list) or not payload:
                return
            for item in payload:
                adv = normalize(item)
                if not adv.ident:
                    continue
                if needle and needle not in adv.summary.lower() and not any(
                    needle in str(p.get("product", "")).lower() for p in adv.products
                ):
                    continue
                yield adv
                emitted += 1
                if limit and emitted >= limit:
                    return
            if len(payload) < per_page:
                return
            page += 1


def normalize(item: dict) -> Advisory:
    ghsa_id = (item.get("ghsa_id") or "").strip()
    ident = (item.get("cve_id") or ghsa_id or "").strip()
    cwes: list[str] = []
    for w in item.get("cwes") or []:
        value = w.get("cwe_id") if isinstance(w, dict) else str(w)
        if (value or "").upper().startswith("CWE-"):
            cwes.append(value.upper())
    commits: list[FixCommit] = []
    refs: list[dict] = []
    for ref in item.get("references") or []:
        url = ref if isinstance(ref, str) else (ref.get("url") or "")
        refs.append({"url": url, "tags": []})
        m = _COMMIT_RX.search(url or "")
        if m:
            commits.append(FixCommit(repo=m.group(1), sha=m.group(2), url=url, tagged=True))
    raw_score = (item.get("cvss") or {}).get("score")
    score = float(raw_score) if raw_score is not None else None
    return Advisory(
        ident=ident,
        source="ghsa",
        summary=item.get("summary") or "",
        cwes=sorted(set(cwes)),
        published=_epoch(item.get("published_at")),
        modified=_epoch(item.get("updated_at")),
        cvss=score,
        severity=severity_from(score, item.get("severity")),
        products=[
            {
                "vendor": (v.get("package") or {}).get("ecosystem"),
                "product": (v.get("package") or {}).get("name"),
                "version": v.get("vulnerable_version_range"),
                "vulnerable": True,
            }
            for v in (item.get("vulnerabilities") or [])
        ],
        refs=refs,
        fix_commits=commits,
    )


def _epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    cleaned = ts[:26].replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return time.mktime(time.strptime(cleaned, fmt))
        except ValueError:
            continue
    return None