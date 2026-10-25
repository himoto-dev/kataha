"""Match fingerprinted software against known vulnerabilities.

Data source is the NVD 2.0 REST API, which needs no key for this volume. Every
lookup is cached on disk so a rescan costs nothing and the evidence stays
reproducible after NVD changes.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

CACHE = Path("runs/global/cve-cache")
# Raw NVD items from the most recent lookup, kept so range filtering can use
# the configurations block instead of re-requesting.
_RAW: list = [None]
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = "h1ops-cve/1.0"

# NVD keys the CPE product on a canonical name. Our fingerprints vary.
# NVD matches on a CPE whose vendor and product are exact tokens. "a:*:php"
# is rejected, so both halves are mapped here.
CPE_VENDOR = {
    "php": "php",
    "wordpress": "wordpress",
    "apache httpd": "apache",
    "microsoft iis": "microsoft",
    "nginx": "nginx",
    "drupal": "drupal",
    "joomla": "joomla",
    "typo3": "typo3",
    "jquery": "jquery",
    "bootstrap": "getbootstrap",
    "react": "facebook",
    "tomcat": "apache",
    "jetty": "eclipse",
    "grafana": "grafana",
    "jenkins": "jenkins",
    "gitlab": "gitlab",
    "kibana": "elastic",
    "elasticsearch": "elastic",
    "express": "expressjs",
    "laravel": "laravel",
    "django": "djangoproject",
    "symfony": "symfony",
    "codeigniter": "codeigniter",
    "varnish": "varnish-software",
    "envoy": "envoyproxy",
    "opencart": "opencart",
    "magento": "magento",
    "rails": "rubyonrails",
    "ruby on rails": "rubyonrails",
    "openresty": "openresty",
    "gunicorn": "gunicorn",
    "waitress": "waitress",
    "twisted": "twisted",
    "python": "python",
    "rack": "rack",
    "contao": "contao",
    "craft cms": "craft_cms",
    "strapi": "strapi",
    "ghost": "ghost",
    "wix": "wix",
    "squarespace": "squarespace",
    "webflow": "webflow",
    "fastly": "fastly",
    "cloudfront": "amazon",
    "vercel": "vercel",
    "netlify": "netlify",
    "azure": "microsoft",
    "google cloud storage": "google",
}

CPE_PRODUCT = {
    "apache httpd": "http_server",
    "microsoft iis": "internet_information_services",
    "wordpress": "wordpress",
    "drupal": "drupal",
    "joomla": "joomla",
    "typo3": "typo3",
    "php": "php",
    "nginx": "nginx",
    "jquery": "jquery",
    "bootstrap": "bootstrap",
    "react": "react",
    "next.js": "next.js",
    "laravel": "laravel",
    "django": "django",
    "tomcat": "tomcat",
    "jetty": "jetty",
    "grafana": "grafana",
    "jenkins": "jenkins",
    "gitlab": "gitlab",
    "kibana": "kibana",
    "elasticsearch": "elasticsearch",
    "express": "express",
    "opencart": "opencart",
    "magento": "magento",
    "shopify": "shopify",
    "codeigniter": "codeigniter",
    "symfony": "symfony",
    "rails": "rails",
    "ruby on rails": "rails",
    "varnish": "varnish",
    "envoy": "envoy",
}

# A version-bearing CVE is only interesting when the impact is consequential.
SEVERITY_WEIGHT = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.45, "LOW": 0.2}


@dataclass
class Cve:
    id: str
    description: str = ""
    score: float = 0.0
    severity: str = ""
    published: str = ""
    url: str = ""

    def as_dict(self) -> dict:
        return {"id": self.id, "score": self.score, "severity": self.severity,
                "published": self.published[:10], "url": self.url,
                "description": self.description[:400]}


@dataclass
class MatchResult:
    product: str
    version: str
    cves: list = field(default_factory=list)
    error: str = ""
    cached: bool = False

    def as_dict(self) -> dict:
        return {"product": self.product, "version": self.version,
                "count": len(self.cves), "error": self.error,
                "cached": self.cached,
                "cves": [c.as_dict() for c in self.cves]}

    def confidence(self) -> float:
        """How reportable this looks: version-specific and severe."""
        if not self.version or not self.cves:
            return 0.0
        best = max((SEVERITY_WEIGHT.get(c.severity.upper(), 0.2) for c in self.cves),
                   default=0.0)
        return round(min(0.35 + best * 0.45, 0.85), 3)


def _cache_path(product: str, version: str) -> Path:
    safe = re.sub(r"[^a-z0-9.]+", "_", ("%s_%s" % (product, version)).lower())
    return CACHE / (safe + ".json")


def _vtuple(v: str) -> tuple:
    parts = []
    for chunk in (v or "").split("."):
        num = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts + [0] * (4 - len(parts)))[:4]


def _in_range(version: str, cpe_match: dict) -> bool:
    """Decide whether our version falls inside one NVD cpeMatch range.

    NVD stores affected ranges as versionStartIncluding / versionEndExcluding
    and friends. A product-wide lookup returns every CVE ever filed against the
    product, including ones fixed years before the version we observed, so the
    range has to be applied before a CVE is reported.
    """
    v = _vtuple(version)
    saw_bound = False
    for key in ("versionStartIncluding", "versionStartExcluding",
                "versionEndIncluding", "versionEndExcluding"):
        raw = cpe_match.get(key)
        if not raw:
            continue
        saw_bound = True
        bound = _vtuple(str(raw))
        if key == "versionStartIncluding" and not v >= bound:
            return False
        if key == "versionStartExcluding" and not v > bound:
            return False
        if key == "versionEndIncluding" and not v <= bound:
            return False
        if key == "versionEndExcluding" and not v < bound:
            return False
    exact = cpe_match.get("version")
    if exact and exact not in ("*", "-"):
        return _vtuple(str(exact)) == v

    # Most entries carry no range keys at all: the affected version is baked
    # into the criteria string itself. CPE 2.3 puts it at index 5.
    criteria = cpe_match.get("criteria") or ""
    if criteria.startswith("cpe:2.3:"):
        parts = criteria.split(":")
        if len(parts) > 5:
            crit_version = parts[5]
            if crit_version not in ("*", "-", ""):
                return _vtuple(crit_version) == v

    return saw_bound


def range_covers(version: str, raw_items: list) -> set:
    """Every CVE id whose NVD configuration actually covers this version."""
    keep: set = set()
    for item in raw_items:
        cve = item.get("cve") or {}
        cid = cve.get("id")
        if not cid:
            continue
        for conf in cve.get("configurations") or []:
            for node in conf.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    if m.get("vulnerable") is False:
                        continue
                    if _in_range(version, m):
                        keep.add(cid)
    return keep


def _nvd_lookup(product: str, version: str, *, timeout: float = 40.0) -> list[Cve]:
    cpe_product = CPE_PRODUCT.get(product, product).replace(" ", "_")
    cpe_vendor = CPE_VENDOR.get(product, cpe_product).replace(" ", "_")
    cpe = "cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*" % (cpe_vendor, cpe_product, version)
    url = "%s?cpeName=%s" % (NVD, cpe)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        doc = json.loads(r.read(8_000_000).decode("utf-8", "replace"))
    _RAW[0] = doc.get("vulnerabilities", [])

    out: list[Cve] = []
    for item in doc.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        cid = cve.get("id", "")
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score = 0.0
        sev = ""
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData") or {}
                score = float(data.get("baseScore") or 0)
                sev = (data.get("baseSeverity")
                       or (entries[0].get("baseSeverity") or "")).upper()
                break
        out.append(Cve(id=cid, description=desc, score=score, severity=sev,
                       published=cve.get("published", ""),
                       url="https://nvd.nist.gov/vuln/detail/" + cid))
    out.sort(key=lambda c: -c.score)
    return out



def _nvd_product_search(product: str, version: str, *, timeout: float = 40.0,
                        max_pages: int = 1) -> list[Cve]:
    """Product-level search, filtered to CVEs whose text names this version area."""
    cpe_product = CPE_PRODUCT.get(product, product).replace(" ", "_")
    cpe_vendor = CPE_VENDOR.get(product, cpe_product).replace(" ", "_")
    vm = "cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*" % (cpe_vendor, cpe_product)
    url = "%s?virtualMatchString=%s&resultsPerPage=100" % (NVD, vm)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        doc = json.loads(r.read(16_000_000).decode("utf-8", "replace"))

    major_minor = ".".join(version.split(".")[:2])
    out: list[Cve] = []
    for item in doc.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        # Keep only entries that talk about this release line; otherwise the
        # product-wide list is pure noise.
        if major_minor and major_minor not in desc:
            continue
        score = 0.0
        sev = ""
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData") or {}
                score = float(data.get("baseScore") or 0)
                sev = (data.get("baseSeverity")
                       or (entries[0].get("baseSeverity") or "")).upper()
                break
        out.append(Cve(id=cve.get("id", ""), description=desc, score=score,
                       severity=sev, published=cve.get("published", ""),
                       url="https://nvd.nist.gov/vuln/detail/" + cve.get("id", "")))
    out.sort(key=lambda c: -c.score)
    return out


def match(product: str, version: str, *, use_cache: bool = True,
          timeout: float = 40.0) -> MatchResult:
    res = MatchResult(product=product, version=version)
    if not product:
        res.error = "no product"
        return res
    if not version or not re.match(r"^[0-9][0-9A-Za-z.\-]*$", version):
        res.error = "no usable version"
        return res

    path = _cache_path(product, version)
    if use_cache and path.exists():
        try:
            cached = json.loads(path.read_text(encoding="utf-8"))
            res.cves = [Cve(**c) for c in cached]
            res.cached = True
            return res
        except Exception:  # noqa: BLE001
            pass

    try:
        res.cves = _nvd_lookup(product, version, timeout=timeout)
    except urllib.error.HTTPError as exc:
        res.error = "NVD HTTP %d" % exc.code
        return res
    except Exception as exc:  # noqa: BLE001
        res.error = str(exc)[:120]
        return res

    # An exact CPE often returns nothing because NVD records the release with an
    # update component. Fall back to a product-wide search and keep only the
    # entries whose description actually mentions the version in range form.
    if len(res.cves) < 3:
        try:
            extra = _nvd_product_search(product, version, timeout=timeout)
            seen = {c.id for c in res.cves}
            for c in extra:
                if c.id not in seen:
                    res.cves.append(c)
            res.cves.sort(key=lambda c: -c.score)
        except Exception as exc:  # noqa: BLE001
            res.error = "fallback failed: " + str(exc)[:100]

    # Drop anything whose NVD range does not actually include this version.
    raw = _RAW[0] or []
    if raw:
        keep = range_covers(version, raw)
        if keep:
            res.cves = [c for c in res.cves if c.id in keep]

    CACHE.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([c.as_dict() for c in res.cves], indent=1),
                    encoding="utf-8")
    return res


def match_fingerprint(fp, *, min_score: float = 0.0, delay: float = 7.0) -> list[MatchResult]:
    """Look up every versioned product in a fingerprint."""
    out: list[MatchResult] = []
    for p in fp.versioned():
        r = match(p.name, p.version)
        if min_score and not any(c.score >= min_score for c in r.cves):
            time.sleep(delay)
            continue
        out.append(r)
        if not r.cached:
            time.sleep(delay)  # NVD asks for <= 5 requests / 30s without a key
    return out
