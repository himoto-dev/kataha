"""NVD 2.0 feed -> :class:`kataha.core.models.Advisory`.

The only interesting transformation is fix-commit extraction. NVD publishes
patch references under a tag; a GitHub commit URL under that tag is the diff we
need to find sibling paths, so those are pulled out and kept with the advisory
rather than left buried in `refs`.
"""

from __future__ import annotations

import re
import time
from typing import Iterator

from kataha.core.errors import AdapterError
from kataha.core.models import Advisory, FixCommit, Severity
from kataha.util.cache import HttpCache

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_PER_PAGE = 2000

# Commit URLs, not just GitHub ones. OpenSSL publishes fixes through
# git.openssl.org and GitLab through /-/commit/, and restricting this to GitHub
# meant 60 OpenSSL advisories contributed zero fix commits -- the range measurement
# then had nothing to measure.
_COMMIT_RX = re.compile(
    r"https?://(?:www\.)?(?:"
    r"github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})"
    r"|gitlab\.com/([\w.-]+(?:/[\w.-]+)+)/-/commit/([0-9a-f]{7,40})"
    r"|(?:[\w.-]+)/?(?:[\w./?=;&-]*?)(?:;h=|/commit/|[?&]id=)([0-9a-f]{12,40})"
    r")"
)
_PATCH_TAGS = {"patch", "vendor advisory", "third party advisory", "mitigation"}


class NvdFeed:
    """:class:`kataha.ports.feed.AdvisoryFeed` for NVD."""

    name = "nvd"

    def __init__(self, cache: HttpCache | None = None) -> None:
        self.cache = cache or HttpCache()

    def iter_advisories(
        self,
        keyword: str | None = None,
        cpe: str | None = None,
        limit: int | None = None,
        offline: bool = False,
    ) -> Iterator[Advisory]:
        if not keyword and not cpe:
            raise AdapterError("NVD requires keyword or cpe; refusing a blind full export")
        per_page = min(limit or 500, MAX_PER_PAGE)
        start = 0
        emitted = 0
        while True:
            url = self.cache.build(
                BASE, keywordSearch=keyword, cpeName=cpe,
                resultsPerPage=per_page, startIndex=start,
            )
            payload = self.cache.get_json(url, offline=offline)
            items = payload.get("vulnerabilities") or []
            if not items:
                return
            for item in items:
                yield normalize(item)
                emitted += 1
                if limit and emitted >= limit:
                    return
            total = int(payload.get("totalResults") or 0)
            start += len(items)
            if start >= total:
                return


def normalize(item: dict) -> Advisory:
    cve = item.get("cve") or {}
    ident = (cve.get("id") or "").strip()
    summary = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            summary = d.get("value") or ""
            break
    cwes = sorted({
        d.get("value", "")
        for w in (cve.get("weaknesses") or [])
        for d in (w.get("description") or [])
        if (d.get("value") or "").startswith("CWE-")
    })
    cvss, sev = _cvss(cve)
    return Advisory(
        ident=ident,
        source="nvd",
        summary=summary,
        cwes=cwes,
        published=_epoch(cve.get("published")),
        modified=_epoch(cve.get("lastModified")),
        cvss=cvss,
        severity=severity_from(cvss, sev),
        products=_products(cve),
        refs=[{"url": r.get("url"), "tags": r.get("tags") or []}
              for r in (cve.get("references") or [])],
        fix_commits=_fix_commits(cve),
    )


def severity_from(cvss: float | None, label: str | None = None) -> Severity:
    if label:
        s = Severity.parse(label)
        if s is not Severity.INFO:
            return s
    if cvss is None:
        return Severity.INFO
    if cvss >= 9.0:
        return Severity.CRITICAL
    if cvss >= 7.0:
        return Severity.HIGH
    if cvss >= 4.0:
        return Severity.MEDIUM
    if cvss > 0.0:
        return Severity.LOW
    return Severity.INFO


def _cvss(cve: dict) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData") or {}
            score = data.get("baseScore")
            label = data.get("baseSeverity") or arr[0].get("baseSeverity")
            return (float(score) if score is not None else None), label
    return None, None


def _products(cve: dict) -> list[dict]:
    out: list[dict] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = (match.get("criteria") or "").split(":")
                if len(parts) > 5:
                    out.append({
                        "vendor": parts[3],
                        "product": parts[4],
                        "version": parts[5],
                        "vulnerable": bool(match.get("vulnerable")),
                    })
    return out


def _fix_commits(cve: dict) -> list[FixCommit]:
    seen: set[str] = set()
    out: list[FixCommit] = []
    for ref in cve.get("references") or []:
        url = ref.get("url") or ""
        m = _COMMIT_RX.search(url)
        if not m:
            continue
        groups = m.groups()
        # github -> (repo, sha), gitlab -> (repo, sha), generic -> (sha,)
        pairs = [(groups[0], groups[1]), (groups[2], groups[3])]
        repo, sha = "", ""
        for maybe_repo, maybe_sha in pairs:
            if maybe_repo and maybe_sha:
                repo, sha = maybe_repo, maybe_sha
                break
        if not sha:
            sha = groups[4] or ""
            repo = _repo_from_url(url)
        if not sha:
            continue
        # A decimal row id is valid hex, so "?id=40333169" parsed as a commit. A
        # real abbreviated sha of this length contains at least one letter.
        if len(sha) < 40 and not any(c in "abcdef" for c in sha):
            continue
        key = f"{repo}@{sha}"
        if key in seen:
            continue
        seen.add(key)
        tags = {t.lower() for t in (ref.get("tags") or [])}
        out.append(FixCommit(repo=repo, sha=sha, url=url, tagged=bool(_PATCH_TAGS & tags)))
    return out


def _repo_from_url(url: str) -> str:
    """Best-effort owner/name for a non-GitHub commit URL.

    The measurement only needs something stable to group by; the checkout is
    supplied by the operator, so this does not have to be canonical.
    """
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    host = parts.netloc.replace("www.", "")
    path = parts.path.strip("/")
    for marker in ("/commit/", "/-/commit/"):
        if marker in path:
            path = path.split(marker)[0]
            break
    return (host + "/" + path.strip("/")) if path else host


def _epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return time.mktime(time.strptime(ts[:26], fmt))
        except ValueError:
            continue
    return None
