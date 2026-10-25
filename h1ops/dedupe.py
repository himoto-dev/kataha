"""Duplicate avoidance: disclosed-report corpus search plus local similarity scoring.

HackerOne's hacktivity Lucene dialect accepts only the documented filter fields
(team, disclosed, severity_rating, cwe, substate, ...). A `title:` clause is
accepted syntactically but matches nothing, so this module pulls the disclosed
corpus for a program once and scores candidates locally instead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .client import H1Client
from .store import Store, fingerprint

STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "via", "when",
    "allows", "allow", "using", "user", "users", "can", "could", "may", "will",
    "http", "https", "www", "com", "net", "org", "pixiv", "hackerone",
}


def keywords(text: str, limit: int = 8) -> list[str]:
    tokens = re.findall(r"[A-Za-z0-9_\-]{4,}", text.lower())
    seen: list[str] = []
    for token in tokens:
        if token in STOPWORDS or token in seen:
            continue
        seen.append(token)
        if len(seen) >= limit:
            break
    return seen


def corpus_query(handle: str, *, disclosed_only: bool = True, severity: str | None = None) -> str:
    parts = [f"team:{handle}"]
    if disclosed_only:
        parts.append("disclosed:true")
    if severity:
        parts.append(f"severity_rating:{severity}")
    return " AND ".join(parts)


@dataclass
class DuplicateHit:
    report_id: str
    title: str
    url: str
    severity: str
    disclosed_at: str
    score: float

    def as_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "url": self.url,
            "severity": self.severity,
            "disclosed_at": self.disclosed_at,
            "score": round(self.score, 3),
        }


def _overlap(a: str, b: str) -> float:
    """Blend Jaccard with containment so short titles still match long ones."""
    ka = set(keywords(a, 10))
    kb = set(keywords(b, 10))
    if not ka or not kb:
        return 0.0
    inter = len(ka & kb)
    jaccard = inter / len(ka | kb)
    containment = inter / min(len(ka), len(kb))
    return round(0.5 * jaccard + 0.5 * containment, 4)


def fetch_corpus(client: H1Client, handle: str, *, pages: int = 10, page_size: int = 100) -> list[dict]:
    """Pull disclosed reports for one program. Returns normalized rows."""
    rows: list[dict] = []
    seen: set[str] = set()
    for page in range(1, pages + 1):
        resp = client.request(
            "GET",
            "/hackers/hacktivity",
            params={
                "queryString": corpus_query(handle),
                "sort": "-disclosed_at",
                "page[size]": page_size,
                "page[number]": page,
            },
        )
        items = resp.items()
        if not items:
            break
        new = 0
        for item in items:
            rid = str(item.get("id") or "")
            if not rid or rid in seen:
                continue
            attrs = item.get("attributes") or {}
            title = str(attrs.get("title") or "")
            if not title:
                continue
            seen.add(rid)
            new += 1
            rows.append(
                {
                    "id": rid,
                    "title": title,
                    "url": str(attrs.get("url") or f"https://hackerone.com/reports/{rid}"),
                    "severity": str(attrs.get("severity_rating") or ""),
                    "disclosed_at": str(attrs.get("disclosed_at") or ""),
                    "cwe": str(attrs.get("cwe") or ""),
                    "amount": attrs.get("total_awarded_amount"),
                }
            )
        if len(items) < page_size or new == 0:
            break
    return rows


def search_hacktivity(
    client: H1Client,
    handle: str,
    title: str,
    *,
    pages: int = 10,
    threshold: float = 0.12,
    limit: int = 15,
) -> list[DuplicateHit]:
    hits: list[DuplicateHit] = []
    for row in fetch_corpus(client, handle, pages=pages):
        score = _overlap(title, row["title"])
        if score < threshold:
            continue
        hits.append(
            DuplicateHit(
                report_id=row["id"],
                title=row["title"],
                url=row["url"],
                severity=row["severity"],
                disclosed_at=row["disclosed_at"],
                score=score,
            )
        )
    hits.sort(key=lambda h: h.score, reverse=True)
    return hits[:limit]


def local_duplicate(store: Store, handle: str, asset: str, vuln_class: str, parameter: str = "") -> dict | None:
    fp = fingerprint(handle, asset, vuln_class, parameter)
    for row in store.findings(handle):
        if row["fingerprint"] == fp:
            return dict(row)
    return None
