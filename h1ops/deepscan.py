"""Deep passive scanner: profiles hosts, harvests bundles, runs non-intrusive checks."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .store import Store

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
]


@dataclass
class HostProfile:
    url: str
    status: int = 0
    final_url: str = ""
    title: str = ""
    server: str = ""
    powered_by: str = ""
    ctype: str = ""
    length: int = 0
    headers: dict = field(default_factory=dict)
    missing_headers: list = field(default_factory=list)
    cookies: list = field(default_factory=list)
    scripts: list = field(default_factory=list)
    forms: int = 0
    inputs: int = 0
    password_inputs: int = 0
    file_inputs: int = 0
    form_actions: list = field(default_factory=list)
    api_paths: list = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "final_url": self.final_url,
            "title": self.title,
            "server": self.server,
            "powered_by": self.powered_by,
            "ctype": self.ctype,
            "length": self.length,
            "missing_headers": self.missing_headers,
            "cookies": self.cookies,
            "scripts": self.scripts[:20],
            "forms": self.forms,
            "inputs": self.inputs,
            "password_inputs": self.password_inputs,
            "file_inputs": self.file_inputs,
            "form_actions": self.form_actions[:10],
            "api_paths": self.api_paths[:30],
            "error": self.error,
        }


def _fetch(url: str, *, method: str = "GET", headers: dict | None = None, timeout: float = 20.0, limit: int = 800_000):
    req = urllib.request.Request(url, method=method)
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
    req.add_header("Accept-Language", "ja,en-US;q=0.9,en;q=0.8")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    started = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(limit).decode("utf-8", "replace")
        return {
            "status": resp.status,
            "headers": {k.lower(): v for k, v in resp.headers.items()},
            "body": body,
            "final": resp.geturl(),
            "elapsed": time.time() - started,
        }


def _fetch_safe(url: str, **kw) -> dict:
    try:
        return _fetch(url, **kw)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(200_000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return {
            "status": exc.code,
            "headers": {k.lower(): v for k, v in (exc.headers or {}).items()},
            "body": body,
            "final": url,
            "elapsed": 0.0,
        }
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        return {"status": -1, "headers": {}, "body": "", "final": url, "elapsed": 0.0, "error": str(exc)[:200]}


HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def profile_host(url: str) -> HostProfile:
    """Profile one host. Rejects strings that are not valid DNS names.

    Certificate transparency logs occasionally contain malformed entries
    (for example a stray leading label), and those must not reach urllib.
    """
    raw = url.strip()
    candidate = raw.replace("https://", "").replace("http://", "").split("/")[0].lower()
    if not HOSTNAME_RE.match(candidate):
        p = HostProfile(url=raw)
        p.error = "invalid hostname"
        return p
    target = "https://" + candidate
    p = HostProfile(url=target)
    r = _fetch_safe(target)
    p.status = r["status"]
    p.final_url = r.get("final", target)
    p.headers = r["headers"]
    p.error = r.get("error", "")
    body = r["body"]
    p.length = len(body)
    p.ctype = p.headers.get("content-type", "")
    p.server = p.headers.get("server", "")
    p.powered_by = p.headers.get("x-powered-by", "")
    p.missing_headers = [h for h in SECURITY_HEADERS if h not in p.headers]
    for raw in p.headers.get("set-cookie", "").split(","):
        if "=" in raw:
            p.cookies.append(raw.strip()[:120])
    m = re.search(r"<title[^>]*>(.{0,200}?)</title>", body, re.S | re.I)
    if m:
        p.title = re.sub(r"\s+", " ", m.group(1)).strip()
    p.scripts = [urllib.parse.urljoin(target, s) for s in re.findall(r'<script[^>]+src="([^"]+)"', body)]
    p.forms = len(re.findall(r"<form", body, re.I))
    p.inputs = len(re.findall(r"<input", body, re.I))
    p.password_inputs = len(re.findall(r'<input[^>]+type\s*=\s*["\']?password', body, re.I))
    p.file_inputs = len(re.findall(r'<input[^>]+type\s*=\s*["\']?file', body, re.I))
    p.form_actions = sorted(set(
        a for a in re.findall(r'<form[^>]*action\s*=\s*["\']([^"\']{0,120})', body, re.I) if a
    ))[:10]
    p.api_paths = sorted(set(re.findall(r'["\x60](/[a-zA-Z0-9_\-./]*(?:api|ajax|graphql)[a-zA-Z0-9_\-./]*)["\x60]', body)))[:30]
    return p


ENDPOINT_RE = re.compile(r'["\x60](/[a-zA-Z0-9_\-.]+(?:/[a-zA-Z0-9_\-{}.$]+){1,5})["\x60]')
HOST_RE = re.compile(r"https://([a-z0-9.\-]+\.[a-z]{2,})", re.I)
SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|bearer)\s*[:=]\s*[\"']([A-Za-z0-9_\-\.]{16,64})[\"']"
)


def harvest_bundles(scripts: list[str], *, limit: int = 8, timeout: float = 25.0) -> dict:
    endpoints: set[str] = set()
    hosts: set[str] = set()
    secrets: list[dict] = []
    fetched = 0
    for src in scripts[:limit]:
        if not src.startswith("http"):
            continue
        r = _fetch_safe(src, timeout=timeout, limit=2_000_000)
        if r["status"] != 200:
            continue
        fetched += 1
        js = r["body"]
        for m in ENDPOINT_RE.findall(js):
            if len(m) > 4 and not m.startswith("//"):
                endpoints.add(m)
        for h in HOST_RE.findall(js):
            hosts.add(h.lower())
        for name, value in SECRET_RE.findall(js):
            if not re.fullmatch(r"[xX*]+", value):
                secrets.append({"bundle": src.split("/")[-1][:60], "kind": name, "sample": value[:8] + "..."})
    return {
        "bundles_fetched": fetched,
        "endpoints": sorted(endpoints)[:400],
        "hosts": sorted(hosts)[:120],
        "secrets": secrets[:30],
    }


PROBE_PATHS = [
    "/robots.txt",
    "/.well-known/security.txt",
    "/sitemap.xml",
    "/.git/config",
    "/.env",
    "/server-status",
]


def surface_checks(url: str) -> list[dict]:
    """Cheap, read-only probes that flag misconfiguration."""
    root = url if url.startswith("http") else "https://" + url
    parsed = urllib.parse.urlsplit(root)
    origin = parsed.scheme + "://" + parsed.netloc
    results: list[dict] = []

    for path in PROBE_PATHS:
        r = _fetch_safe(origin + path, timeout=12)
        body = r["body"][:400]
        interesting = False
        note = ""
        if path == "/.git/config" and r["status"] == 200 and "[core]" in body:
            interesting, note = True, "git config exposed"
        elif path == "/.env" and r["status"] == 200 and "=" in body and "APP_" in body.upper():
            interesting, note = True, "dotenv exposed"
        elif path == "/server-status" and r["status"] == 200 and "Apache Server Status" in body:
            interesting, note = True, "apache status exposed"
        elif path == "/robots.txt" and r["status"] == 200:
            interesting, note = True, body[:200].replace("\n", " | ")
        elif path == "/.well-known/security.txt" and r["status"] == 200:
            interesting, note = True, body[:200].replace("\n", " | ")
        if interesting:
            results.append({"kind": "path", "path": path, "status": r["status"], "note": note})

    # CORS reflection
    r = _fetch_safe(origin, headers={"Origin": "https://evil.example"}, timeout=12)
    acao = r["headers"].get("access-control-allow-origin", "")
    if acao in ("https://evil.example", "*"):
        results.append({"kind": "cors", "path": "/", "status": r["status"], "note": "ACAO " + acao})

    # method handling
    for method in ("OPTIONS", "TRACE"):
        r = _fetch_safe(origin, method=method, timeout=10)
        if method == "TRACE" and r["status"] == 200 and "TRACE" in r["body"][:200]:
            results.append({"kind": "method", "path": "/", "status": r["status"], "note": "TRACE enabled"})
        if method == "OPTIONS":
            allow = r["headers"].get("allow", "")
            if allow:
                results.append({"kind": "method", "path": "/", "status": r["status"], "note": "Allow: " + allow})

    return results


@dataclass
class ScanResult:
    handle: str
    hosts: list[dict] = field(default_factory=list)
    bundle_summary: dict = field(default_factory=dict)
    notes: list[dict] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: float = 0.0

    def as_dict(self) -> dict:
        endpoints = self.bundle_summary.get("endpoints", [])
        hosts = self.bundle_summary.get("hosts", [])
        return {
            "handle": self.handle,
            "hosts": self.hosts,
            "bundles": {
                "endpoints": endpoints[:3000],
                "hosts": hosts[:500],
                "secrets": self.bundle_summary.get("secrets", []),
                "endpoint_count": len(endpoints),
                "host_count": len(hosts),
            },
            "notes": self.notes,
            "duration_s": round(self.finished - self.started, 1),
        }


def scan_program(store: Store, handle: str, *, max_hosts: int = 40, delay: float = 1.0) -> ScanResult:
    rows = [r for r in store.scopes(handle) if (r["asset_type"] or "").upper() in ("URL", "WILDCARD")]
    result = ScanResult(handle=handle)
    all_endpoints: set[str] = set()
    all_hosts: set[str] = set()
    all_secrets: list[dict] = []

    for row in rows[:max_hosts]:
        ident = (row["asset_identifier"] or "").strip()
        if not ident:
            continue
        target = ident.lstrip("*.")
        if ident.startswith("*."):
            target = ident[2:]
        profile = profile_host(target)
        result.hosts.append(profile.as_dict())
        store.upsert_endpoint(handle, profile.url, profile.status, profile.title, profile.server)

        if profile.scripts:
            summary = harvest_bundles(profile.scripts)
            all_endpoints.update(summary["endpoints"])
            all_hosts.update(summary["hosts"])
            all_secrets.extend(summary["secrets"])
        for note in surface_checks(target):
            note["host"] = target
            result.notes.append(note)
        time.sleep(delay)

    result.bundle_summary = {
        "endpoints": sorted(all_endpoints),
        "hosts": sorted(all_hosts),
        "secrets": all_secrets[:40],
    }
    result.finished = time.time()
    return result


def save_scan(result: ScanResult, root: str = "runs/deepscan") -> Path:
    d = Path(root) / result.handle
    d.mkdir(parents=True, exist_ok=True)
    p = d / (time.strftime("%Y%m%d-%H%M%S") + ".json")
    p.write_text(json.dumps(result.as_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return p

def latest_scan(root: str, handle: str) -> Path | None:
    d = Path(root) / handle
    if not d.exists():
        return None
    files = sorted(d.glob("*.json"))
    return files[-1] if files else None


def diff_scans(previous: dict, current: dict) -> dict:
    """Compare two scan artifacts and report added/removed surface."""
    def hosts_of(scan: dict) -> dict:
        out = {}
        for h in scan.get("hosts", []):
            out[h["url"]] = h
        return out

    def endpoints_of(scan: dict) -> set:
        bundles = scan.get("bundles") or {}
        eps = bundles.get("endpoints")
        if isinstance(eps, list):
            return set(eps)
        return set()

    prev_hosts, cur_hosts = hosts_of(previous), hosts_of(current)
    added_hosts = sorted(set(cur_hosts) - set(prev_hosts))
    removed_hosts = sorted(set(prev_hosts) - set(cur_hosts))

    status_changes = []
    for url in sorted(set(prev_hosts) & set(cur_hosts)):
        before = prev_hosts[url].get("status")
        after = cur_hosts[url].get("status")
        if before != after:
            status_changes.append({"host": url, "before": before, "after": after})

    prev_eps, cur_eps = endpoints_of(previous), endpoints_of(current)
    added_endpoints = sorted(cur_eps - prev_eps)
    removed_endpoints = sorted(prev_eps - cur_eps)

    return {
        "added_hosts": added_hosts,
        "removed_hosts": removed_hosts,
        "status_changes": status_changes,
        "added_endpoints": added_endpoints,
        "removed_endpoints": removed_endpoints,
        "changed": bool(added_hosts or removed_hosts or status_changes or added_endpoints),
    }


def diff_with_previous(handle: str, current_path: Path, root: str = "runs/deepscan") -> dict:
    files = sorted((Path(root) / handle).glob("*.json"))
    current = json.loads(Path(current_path).read_text(encoding="utf-8"))
    earlier = [f for f in files if f.name < Path(current_path).name]
    if not earlier:
        return {"changed": False, "first_run": True, "added_hosts": [], "removed_hosts": [],
                "status_changes": [], "added_endpoints": [], "removed_endpoints": []}
    previous = json.loads(earlier[-1].read_text(encoding="utf-8"))
    result = diff_scans(previous, current)
    result["first_run"] = False
    result["compared_with"] = str(earlier[-1])
    return result

TAKEOVER_FINGERPRINTS = {
    "s3": ["NoSuchBucket", "The specified bucket does not exist"],
    "github": ["There isn't a GitHub Pages site here"],
    "heroku": ["No such app", "heroku | no such app"],
    "azure": ["404 Web Site not found"],
    "shopify": ["Sorry, this shop is currently unavailable"],
    "fastly": ["Fastly error: unknown domain"],
    "pantheon": ["404 error unknown site"],
    "tumblr": ["Whatever you were looking for doesn't currently exist"],
    "wordpress": ["Do you want to register"],
    "unbounce": ["The requested URL was not found on this server"],
}


def resolve_chain(name: str) -> dict:
    import urllib.parse as _up

    out = {"name": name, "cname": [], "a": [], "status": None, "error": ""}
    url = "https://dns.google/resolve?name=%s&type=A" % _up.quote(name)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
        out["status"] = body.get("Status")
        for ans in body.get("Answer", []):
            if ans.get("type") == 5:
                out["cname"].append(str(ans.get("data", "")).rstrip("."))
            elif ans.get("type") == 1:
                out["a"].append(str(ans.get("data", "")))
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)[:120]
    return out


def check_takeover(name: str) -> dict:
    """Resolve a host and look for dangling third-party service fingerprints."""
    chain = resolve_chain(name)
    verdict = "ok"
    evidence = ""

    if chain["error"]:
        return {"name": name, "verdict": "error", "evidence": chain["error"], "cname": [], "a": []}
    if chain["status"] not in (0, None) and not chain["a"] and not chain["cname"]:
        return {"name": name, "verdict": "nxdomain", "evidence": "no record", "cname": [], "a": []}

    if chain["cname"]:
        probe = "https://" + name
        r = _fetch_safe(probe, timeout=15)
        body = r.get("body", "")[:20000]
        for service, marks in TAKEOVER_FINGERPRINTS.items():
            for mark in marks:
                if mark.lower() in body.lower():
                    verdict = "dangling"
                    evidence = service + ": " + mark
                    break
            if verdict == "dangling":
                break
        if verdict == "ok":
            external = [c for c in chain["cname"] if not c.endswith(("fanbox.cc", "pixiv.net", "pixiv.co.jp"))]
            if external:
                verdict = "external-cname"
                evidence = "CNAME to third-party: " + ", ".join(external[:3])

    return {
        "name": name,
        "verdict": verdict,
        "evidence": evidence,
        "cname": chain["cname"],
        "a": chain["a"],
    }
