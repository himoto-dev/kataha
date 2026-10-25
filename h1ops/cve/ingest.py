"""Pull advisories from NVD and GitHub, normalise them, and classify the shape.

Two rules shape this module:

1. **Cache before you need it.** Every response is written to disk under
   runs/cve-cache before parsing. A round can then run with --offline and still
   produce identical briefs, which is what makes a finding reproducible later.
2. **The fix commit is the payload.** The summary tells you what broke; only the
   fix tells you which sibling path was missed. So fix-commit discovery is not
   optional enrichment, it is the point.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable

from h1ops.cve.taxonomy import classify

CACHE = Path("runs/cve-cache")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA = "https://api.github.com/advisories"
UA = "kataha-cve/1.0 (+research)"

# Reference tags NVD uses for patches. Only these are worth following, because
# we want the diff, not the write-up.
PATCH_TAGS = {"patch", "vendor advisory", "third party advisory", "mitigation"}
COMMIT_RX = re.compile(
    r"https?://(?:www\.)?github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})"
)
GHSA_COMMIT_RX = re.compile(r"^https?://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})")


def _cache_path(url: str) -> Path:
    h = hashlib.sha256(url.encode()).hexdigest()[:24]
    return CACHE / (h + ".json.gz")


def _http_json(url: str, offline: bool, headers: dict[str, str] | None = None,
               retries: int = 3) -> Any:
    """GET a JSON document, caching by URL hash. Offline replays the cache."""
    cp = _cache_path(url)
    if offline:
        if not cp.exists():
            raise FileNotFoundError(f"offline and no cache for {url}")
        with gzip.open(cp, "rt", encoding="utf-8") as fh:
            return json.load(fh)
    if cp.exists():
        # Fresh enough for a research round; the corpus does not move hour to hour.
        age = time.time() - cp.stat().st_mtime
        if age < 6 * 3600:
            with gzip.open(cp, "rt", encoding="utf-8") as fh:
                return json.load(fh)
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=45) as resp:
                raw = resp.read()
            data = json.loads(raw)
            cp.parent.mkdir(parents=True, exist_ok=True)
            with gzip.open(cp, "wt", encoding="utf-8") as fh:
                json.dump(data, fh)
            return data
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429):
                time.sleep(6 * (attempt + 1))
                continue
            raise
        except Exception as e:  # noqa: BLE001 - network layer, retry once
            last = e
            time.sleep(2)
    raise RuntimeError(f"fetch failed: {url}: {last}")


def _nvd_cvss(item: dict) -> tuple[float | None, str | None]:
    metrics = item.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData") or {}
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or arr[0].get("baseSeverity")
            return (float(score) if score is not None else None), sev
    return None, None


def _nvd_products(item: dict) -> list[dict]:
    out: list[dict] = []
    for conf in item.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                crit = match.get("criteria") or ""
                parts = crit.split(":")
                if len(parts) > 5:
                    out.append(
                        {
                            "vendor": parts[3],
                            "product": parts[4],
                            "version": parts[5],
                            "vulnerable": bool(match.get("vulnerable")),
                        }
                    )
    return out


def _nvd_fix_commits(item: dict) -> list[dict]:
    commits: list[dict] = []
    seen: set[str] = set()
    for ref in item.get("references") or []:
        url = ref.get("url") or ""
        tags = [t.lower() for t in (ref.get("tags") or [])]
        m = COMMIT_RX.search(url)
        if not m:
            continue
        repo, sha = m.group(1), m.group(2)
        key = repo + "@" + sha
        if key in seen:
            continue
        seen.add(key)
        commits.append(
            {
                "repo": repo,
                "sha": sha,
                "url": url,
                "tagged": bool(PATCH_TAGS & set(tags)),
            }
        )
    return commits


def normalize_nvd(item: dict) -> dict[str, Any]:
    cve = item.get("cve") or {}
    cve_id = cve.get("id") or ""
    descs = cve.get("descriptions") or []
    summary = ""
    for d in descs:
        if d.get("lang") == "en":
            summary = d.get("value") or ""
            break
    if not summary and descs:
        summary = descs[0].get("value") or ""
    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value") or ""
            if v.startswith("CWE-"):
                cwes.append(v)
    cvss, sev = _nvd_cvss(cve)
    return {
        "cve_id": cve_id,
        "source": "nvd",
        "published": _epoch(cve.get("published")),
        "modified": _epoch(cve.get("lastModified")),
        "summary": summary,
        "cwes": sorted(set(cwes)),
        "products": _nvd_products(cve),
        "refs": [{"url": r.get("url"), "tags": r.get("tags") or []}
                 for r in (cve.get("references") or [])],
        "fix_commits": _nvd_fix_commits(cve),
        "cvss": cvss,
        "severity": (sev or "").upper() or None,
    }


def _epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return time.mktime(time.strptime(ts[:26], fmt))
        except ValueError:
            continue
    return None


def fetch_nvd(
    keyword: str | None = None,
    cpe: str | None = None,
    start: int = 0,
    per_page: int = 200,
    offline: bool = False,
) -> list[dict]:
    """One page of NVD results, normalised. NVD caps resultsPerPage at 2000."""
    params: dict[str, Any] = {"resultsPerPage": min(per_page, 2000), "startIndex": start}
    if keyword:
        params["keywordSearch"] = keyword
    if cpe:
        params["cpeName"] = cpe
    url = NVD + "?" + urllib.parse.urlencode(params)
    data = _http_json(url, offline=offline)
    return [normalize_nvd(item) for item in data.get("vulnerabilities") or []]


def fetch_ghsa(
    ecosystem: str | None = None,
    severity: str | None = None,
    per_page: int = 100,
    page: int = 1,
    offline: bool = False,
) -> list[dict]:
    """GitHub advisories. These carry fix versions and sometimes commit links."""
    params: dict[str, Any] = {"per_page": min(per_page, 100), "page": page}
    if ecosystem:
        params["ecosystem"] = ecosystem
    if severity:
        params["severity"] = severity
    url = GHSA + "?" + urllib.parse.urlencode(params)
    data = _http_json(url, offline=offline, headers={"Accept": "application/vnd.github+json"})
    if not isinstance(data, list):
        return []
    out: list[dict] = []
    for a in data:
        ghsa_id = a.get("ghsa_id") or ""
        # Reuse cve_id as the primary key; fall back to the GHSA id when no CVE.
        ident = (a.get("cve_id") or ghsa_id or "").strip()
        if not ident:
            continue
        cwes: list[str] = []
        for w in a.get("cwes") or []:
            if isinstance(w, dict):
                v = w.get("cwe_id") or ""
            else:
                v = str(w)
            if v.upper().startswith("CWE-"):
                cwes.append(v.upper())
        commits: list[dict] = []
        for r in a.get("references") or []:
            url_r = r if isinstance(r, str) else (r.get("url") or "")
            m = GHSA_COMMIT_RX.search(url_r)
            if m:
                commits.append({"repo": m.group(1), "sha": m.group(2),
                                "url": url_r, "tagged": True})
        sev = (a.get("severity") or "").upper() or None
        out.append(
            {
                "cve_id": ident,
                "source": "ghsa",
                "published": _epoch(a.get("published_at")),
                "modified": _epoch(a.get("updated_at")),
                "summary": a.get("summary") or "",
                "cwes": sorted(set(cwes)),
                "products": [
                    {"vendor": (v.get("package") or {}).get("ecosystem"),
                     "product": (v.get("package") or {}).get("name"),
                     "version": v.get("vulnerable_version_range"),
                     "vulnerable": True}
                    for v in (a.get("vulnerabilities") or [])
                ],
                "refs": [{"url": (r if isinstance(r, str) else r.get("url")),
                          "tags": []} for r in (a.get("references") or [])],
                "fix_commits": commits,
                "cvss": ((a.get("cvss") or {}).get("score")),
                "severity": sev,
            }
        )
    return out


def ingest_advisories(
    store,
    advisories: Iterable[dict],
    verbose: bool = False,
) -> dict[str, int]:
    """Classify each advisory into patterns and persist. Returns counters."""
    stats = {"seen": 0, "stored": 0, "classified": 0, "with_fix": 0, "patterns": 0}
    for adv in advisories:
        stats["seen"] += 1
        if not adv.get("cve_id"):
            continue
        scored = classify(adv.get("cwes") or [], adv.get("summary") or "")
        store.upsert_advisory(adv)
        store.set_patterns(adv["cve_id"], scored)
        stats["stored"] += 1
        if scored:
            stats["classified"] += 1
            stats["patterns"] += len(scored)
        if adv.get("fix_commits"):
            stats["with_fix"] += 1
        if verbose and scored:
            top = ", ".join(f"{k}:{s}" for k, s in scored[:3])
            print(f"  {adv['cve_id']:<18} {top}")
    store.conn.commit()
    return stats
