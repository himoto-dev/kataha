"""OSV advisories, read from the published per-ecosystem archive.

The GitHub advisories API allows 60 requests an hour without a token, which one
sweep exhausts. OSV publishes the same underlying data as a single zip per
ecosystem at a stable URL, with no authentication and no rate limit, so the whole
corpus can be read offline and re-read for free.

The format is also better structured for this project's question: each affected
entry lists events with an introduced and a fixed version, which is exactly the
range a first-patched claim is about.
"""

from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import zipfile
from typing import Iterator

from kataha.core.errors import AdapterError
from kataha.core.models import Advisory, FixCommit, Severity

BASE = "https://storage.googleapis.com/osv-vulnerabilities"
UA = "kataha/0.1 (+advisory corpus)"

# OSV spells ecosystems its own way.
ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "go": "Go", "maven": "Maven",
    "rubygems": "RubyGems", "composer": "Packagist", "nuget": "NuGet",
    "crates": "crates.io", "debian": "Debian", "alpine": "Alpine",
}

_SEVERITY = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
             "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}


class OsvFeed:
    name = "osv"

    def __init__(self, timeout: float = 180.0) -> None:
        self.timeout = timeout

    def archive_url(self, ecosystem: str) -> str:
        key = (ecosystem or "").lower()
        name = ECOSYSTEMS.get(key, ecosystem)
        if not name:
            raise AdapterError("no ecosystem given")
        return BASE + "/" + name + "/all.zip"

    def fetch_archive(self, ecosystem: str) -> bytes:
        url = self.archive_url(ecosystem)
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            raise AdapterError(url + " returned " + str(exc.code)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(url + " unreachable: " + str(exc)) from None

    def iter_archive(self, blob: bytes, limit: int | None = None) -> Iterator[Advisory]:
        emitted = 0
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.endswith(".json"):
                    continue
                try:
                    item = json.loads(zf.read(info).decode("utf-8", "replace"))
                except (json.JSONDecodeError, KeyError):
                    continue
                adv = normalize(item)
                if not adv.ident:
                    continue
                yield adv
                emitted += 1
                if limit and emitted >= limit:
                    return


def normalize(item: dict) -> Advisory:
    ident = (item.get("id") or "").strip()
    aliases = [str(a) for a in (item.get("aliases") or [])]
    cve = next((a for a in aliases if a.startswith("CVE-")), "")
    severity = _severity(item)
    products = []
    commits: list[FixCommit] = []
    refs = []
    for affected in item.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        introduced = ""
        fixed = ""
        last_affected = ""
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "introduced" in event and not introduced:
                    introduced = str(event["introduced"])
                if "fixed" in event and not fixed:
                    fixed = str(event["fixed"])
                if "last_affected" in event and not last_affected:
                    last_affected = str(event["last_affected"])
        if not introduced and not fixed and not last_affected:
            continue
        # last_affected means "affected up to and including this version, and no fix
        # is named". It is not the same as an open range: the advisory knows where
        # the affected set stops, which makes the claim checkable.
        upper = fixed or last_affected
        products.append({
            "vendor": (package.get("ecosystem") or "").lower(),
            "product": package.get("name") or "",
            "version": (">= " + introduced if introduced else "")
                       + (", <= " + last_affected if last_affected and not fixed else "")
                       + (", < " + fixed if fixed else ""),
            "first_patched": fixed or None,
            "last_affected": last_affected or None,
            "vulnerable": True,
        })
    for ref in item.get("references") or []:
        url = str((ref or {}).get("url") or "")
        refs.append({"url": url, "tags": [str((ref or {}).get("type") or "")]})
        m = _COMMIT.search(url)
        if m:
            commits.append(FixCommit(repo=m.group(1), sha=m.group(2), url=url, tagged=True))
    return Advisory(
        ident=cve or ident,
        source="osv",
        summary=(item.get("summary") or item.get("details") or "")[:400],
        cwes=[str(c) for c in (item.get("database_specific", {}).get("cwe_ids") or [])],
        published=_epoch(item.get("published")),
        modified=_epoch(item.get("modified")),
        cvss=None,
        severity=severity,
        products=products,
        refs=refs,
        fix_commits=commits,
    )


def _severity(item: dict) -> Severity:
    for entry in item.get("severity") or []:
        score = str((entry or {}).get("score") or "")
        if "CVSS" in score.upper():
            return Severity.HIGH
    label = str((item.get("database_specific") or {}).get("severity") or "").upper()
    return _SEVERITY.get(label, Severity.MEDIUM)


def _epoch(ts) -> float | None:
    if not ts:
        return None
    cleaned = str(ts)[:26].replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return time.mktime(time.strptime(cleaned, fmt))
        except ValueError:
            continue
    return None


import re

_COMMIT = re.compile(r"https?://(?:www\.)?github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})")
