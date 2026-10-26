"""Look for what a site publishes without meaning to.

Nothing here guesses. Source maps are looked for at the address of the bundle the
page itself loaded; config files are the conventional names a framework writes; and
every answer is judged against the site's own catch-all so that a single-page app
answering 200 for everything cannot manufacture findings. Three rounds of this
project were spent learning that lesson the hard way.

The output is a list of things that are readable from outside the login page, which is
the only kind of thing an engine without credentials can honestly assess.
"""

from __future__ import annotations

import re
import ssl
from dataclasses import dataclass, field

from kataha.services.soft404 import baseline_path, judge
from kataha.services.survey import classify

UA = "kataha/0.1 (research; single request per path)"

# Conventional names. Not a wordlist: each one is a file a framework writes by
# default, and a 200 is only believed when the body differs from the catch-all.
CONVENTIONAL = (
    "/.well-known/security.txt",
    "/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/.env",
    "/config.json",
    "/appsettings.json",
    "/web.config",
    "/phpinfo.php",
    "/server-status",
    "/actuator/env",
    "/actuator/health",
    # Environment files a framework or CLI writes by convention. .env alone is the
    # template; these are the ones an operator fills in.
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/.env.backup",
    # .NET publishes its settings per environment and Development usually carries
    # the connection strings.
    "/appsettings.Development.json",
    "/appsettings.Production.json",
    # Package-manager and cloud credential files.
    "/.npmrc",
    "/.aws/credentials",
    "/credentials.json",
    "/service-account.json",
    "/google-services.json",
    # Build and orchestration leftovers that name private registries.
    "/Dockerfile",
    "/docker-compose.yml",
    "/package.json",
    "/.DS_Store",
)


# Narrow sets, chosen from what actually produced hits rather than what might.
# Across 658 requests on 24 hosts, the conventional list returned sixteen robots and
# sitemap files, one .env and one configuration; nothing came from .npmrc,
# .aws/credentials or the .NET settings files. Spending seven requests per host on the
# productive set reaches four times as many hosts in the same minute.
PROFILES: dict[str, tuple[str, ...]] = {
    "productive": (
        "/.env",
        "/.env.local",
        "/.env.production",
        "/config.json",
        "/appsettings.Development.json",
        "/.git/config",
        "/actuator/env",
    ),
    "full": CONVENTIONAL,
}

# What a hit means, and how much it is worth saying.
WEIGHT = {
    "source_map": "low",
    "git_config": "medium",
    "env_file": "medium",
    "framework_config": "low",
    "debug_endpoint": "medium",
    "credential_file": "high",
    "meta": "info",
}


@dataclass
class Hit:
    host: str
    path: str
    kind: str
    status: int | None
    bytes_read: int
    snippet: str = ""
    severity: str = "info"
    note: str = ""


@dataclass
class Disclosure:
    host: str
    checked: int = 0
    hits: list[Hit] = field(default_factory=list)
    rejected: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def found(self) -> bool:
        return bool(self.hits)


def _fetch(host: str, path: str, limit: int = 20000, timeout: float = 7.0,
           user_agent: str | None = None):
    import urllib.error
    import urllib.request

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(
        "https://" + host + path,
        headers={"User-Agent": user_agent or UA, "Accept": "*/*"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return (
                response.status,
                response.read(limit).decode("utf-8", "replace"),
                {str(k): str(v) for k, v in response.headers.items()},
                response.geturl(),
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(limit).decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, body, {str(k): str(v) for k, v in (exc.headers or {}).items()}, ""
    except Exception as exc:
        return None, type(exc).__name__, {}, ""


def source_mapping_url(script_body: str) -> str:
    """The map a bundle names for itself, or empty when it names none.

    The sweep used to guess: take each script URL and append ".map". That assumption
    is wrong as often as it is right -- bundles name their map with a
    sourceMappingURL comment, sometimes with a content hash, sometimes not a map at
    all. Reading the comment replaces a guess with a fact and costs the same request.
    """
    import re as _re

    if not script_body:
        return ""
    tail = script_body[-2048:]
    match = _re.search(r"sourceMappingURL=([^\s*]+)", tail)
    if not match:
        return ""
    target = match.group(1).strip().strip("\"'")
    if target.startswith("data:"):
        return "inline"
    return target


def script_urls(html: str, limit: int = 6) -> list[str]:
    """Script sources the page itself references, in order."""
    found = re.findall(r'(?:src|href)="([^"]+[.]js)"', html or "")
    out: list[str] = []
    for src in found:
        path = src if src.startswith("/") else "/" + src
        if path not in out:
            out.append(path)
        if len(out) >= limit:
            break
    return out


# Every kind named in WEIGHT must appear here. A kind without a shape rule is a
# kind that accepts anything, and four separate false-positive classes came from
# exactly that: framework_config accepting HTML, meta accepting anything, a
# truncated map failing to parse, and debug_endpoint never being checked at all.
SHAPE_CHECKED = frozenset({
    "source_map",
    "env_file",
    "git_config",
    "framework_config",
    "credential_file",
    "debug_endpoint",
    "meta",
})


def looks_like(kind: str, payload: str, source_path: str = "") -> bool:
    """Whether the body is the kind of file the path claims to be.

    app.fing.com answered 200 for /web/assets/index-BtEslLIn.js.map with an HTML
    document. The path was real in the sense that it did not match the site's
    catch-all, but a source map is JSON with a mappings key, and counting an HTML
    page as one put a false finding in the sweep. The status and the body length
    both lied; only the shape tells the truth.
    """
    import json as _json
    import re as _re

    text = (payload or "").lstrip()
    if not text:
        return False
    if kind == "source_map":
        if not text.startswith("{"):
            return False
        # The fetch reads a bounded slice, so a 3.7 MB map arrives truncated and
        # json.loads fails on it. Judging by the opening bytes keeps a real map
        # from being rejected for being large -- which is exactly what happened to
        # the one genuine map this sweep has found.
        head = text[:4000]
        if not _re.match(r'\{\s*"version"\s*:', head):
            return False
        return '"mappings"' in head or '"sources"' in head
    if kind == "env_file":
        lines = [l for l in payload.splitlines() if l.strip() and not l.strip().startswith("#")]
        return any("=" in l for l in lines) and not text.startswith("<")
    if kind == "git_config":
        return "[core]" in payload
    if kind == "framework_config":
        if text.startswith(("{", "[")):
            return True
        # Accepting any "<" accepted every HTML page, which turned a Next.js shell
        # served for an unknown path into two configuration-file findings on
        # myaccount.volkskrant.nl. Only a configuration document counts.
        head = text[:80].lower()
        return head.startswith("<?xml") or head.startswith("<configuration") or             head.startswith("<settings") or head.startswith("<appsettings")
    if kind == "debug_endpoint":
        # servicedesk-accpt.portofantwerp.com answered /actuator/env with an HTML
        # page whose script posts a form -- a SAML handoff, not a Spring Boot
        # actuator. Every kind needs its shape checked, not just the ones that had
        # already produced a false positive.
        if text.startswith("<"):
            lowered = text[:200].lower()
            if lowered.startswith("<?xml") or "<server-status" in lowered or                     "<!doctype html" in lowered or "<html" in lowered:
                return False
        if "/actuator/" in source_path:
            try:
                data = _json.loads(payload)
            except Exception:
                return False
            return isinstance(data, dict)
        return len(text) > 0

    if kind == "meta":
        # robots.txt, sitemap.xml and security.txt each have an unmistakable opening.
        # A single-page application answers every unknown path with its shell, and
        # those shells were reaching the hit list as meta files.
        head = text[:400].lower()
        if "/robots.txt" in source_path:
            return head.startswith(("user-agent", "#", "sitemap:"))
        if "/sitemap" in source_path:
            return head.startswith("<?xml") or "<urlset" in head or "<sitemapindex" in head
        if "security.txt" in source_path:
            return "contact:" in head or head.startswith("#")
        return True

    if kind == "credential_file":
        return text.startswith(("{", "[", ";")) or ("=" in payload and "<" not in text[:40])
    return True


def _kind_for(path: str) -> str:
    if path.endswith(".map"):
        return "source_map"
    if path in ("/.git/config", "/.git/HEAD"):
        return "git_config"
    if path.startswith("/.env") and path.endswith(".map"):
        return "source_map"
    if path.startswith("/.env"):
        return "env_file"
    if path.endswith((".npmrc", "/.aws/credentials", "credentials.json",
                      "service-account.json", "google-services.json")):
        return "credential_file"
    if path in ("/config.json", "/appsettings.json", "/web.config") or             "appsettings" in path:
        return "framework_config"
    if path in ("/actuator/env", "/actuator/health", "/server-status", "/phpinfo.php"):
        return "debug_endpoint"
    return "meta"


def inspect(host: str, paths: list[str] | None = None, delay: float = 1.0,
            user_agent: str | None = None, include_source_maps: bool = True) -> Disclosure:
    """Check conventional names and the source maps of the page's own bundles."""
    import time

    result = Disclosure(host=host)
    marker = baseline_path()
    # A host that cannot answer the baseline cannot answer anything, and eight
    # further timeouts teach nothing. One sweep spent twenty minutes on that.
    status, body, _, _ = _fetch(host, marker, timeout=6.0, user_agent=user_agent)
    if status is None:
        result.error = "baseline failed: " + str(body)[:60]
        return result
    baseline = body

    targets: list[str] = []
    status_root, html, _, _ = _fetch(host, "/", timeout=8.0, user_agent=user_agent)
    result.checked += 1
    time.sleep(delay)
    if include_source_maps and status_root == 200:
        for src in script_urls(html):
            code, body, _h, _f = _fetch(host, src, limit=400_000, timeout=20.0,
                                        user_agent=user_agent)
            result.checked += 1
            named = source_mapping_url(body) if code == 200 else ""
            if named == "inline":
                # The map is inside the bundle; nothing to fetch.
                continue
            if named and not named.startswith("http"):
                targets.append(named if named.startswith("/") else "/" + named.lstrip("./"))
            elif code == 200:
                # Three live bundles -- superdrug, hyves, posti -- carried no
                # sourceMappingURL comment at all, and their maps were found by
                # appending .map. The comment is the better evidence when it exists
                # and absent otherwise, so both are tried rather than one replacing
                # the other.
                targets.append(src + ".map")
    targets.extend(paths if paths is not None else PROFILES["full"])

    consecutive_failures = 0
    for path in targets:
        code, payload, headers, _ = _fetch(host, path, timeout=5.0, user_agent=user_agent)
        result.checked += 1
        if code is None:
            consecutive_failures += 1
            # A host that times out twice is not going to answer the fifth path
            # either. Without this cap a sweep over seventy hosts spent twenty
            # minutes inside eight timeouts per unresponsive host.
            if consecutive_failures >= 2:
                result.error = "stopped after two timeouts"
                return result
            time.sleep(delay)
            continue
        consecutive_failures = 0
        verdict = judge(path, code, payload, baseline)
        edge = classify(code, headers, payload)
        kind = _kind_for(path)
        if verdict.exists and edge != "blocked" and not looks_like(kind, payload, path):
            # Right path, wrong file. Recorded, not reported.
            result.rejected.append(path)
            verdict.exists = False
        if verdict.exists and edge != "blocked":
            result.hits.append(
                Hit(
                    host=host,
                    path=path,
                    kind=kind,
                    status=code,
                    bytes_read=len(payload),
                    snippet=" ".join(payload.split())[:120],
                    severity=WEIGHT.get(kind, "info"),
                )
            )
        time.sleep(delay)
    return result


def summarise(results: list[Disclosure]) -> dict:
    from collections import Counter

    kinds = Counter(h.kind for r in results for h in r.hits)
    return {
        "hosts": len(results),
        "checked": sum(r.checked for r in results),
        "hosts_with_hits": sum(1 for r in results if r.found),
        "hits": sum(len(r.hits) for r in results),
        "kinds": dict(kinds.most_common()),
        "errors": [r.error for r in results if r.error],
    }


# A map is only worth fetching whole when it is small enough to hold. The largest
# one that produced a real key was 19.8 MB; anything past this is almost certainly a
# vendored bundle with nothing application-specific in it.
MAX_MAP_BYTES = 40_000_000


def scan_source_maps(hits: list[Hit], user_agent: str | None = None,
                     max_bytes: int = MAX_MAP_BYTES) -> list:
    """Fetch each source-map hit once and look inside it for credentials.

    Kept separate from inspect() because a map is tens of megabytes and most contain
    only vendored code. Running it on every map a sweep finds would be the expensive
    half of the work for a rare payoff, so the caller decides when to pay.
    """
    from kataha.services.secretscan import scan_map

    findings = []
    for hit in hits:
        if hit.kind != "source_map":
            continue
        status, body, _headers, _final = _fetch(
            hit.host, hit.path, limit=max_bytes, timeout=45.0, user_agent=user_agent
        )
        if status is None or not body:
            continue
        for candidate in scan_map(body):
            candidate.source = (candidate.source or "") + " @ " + hit.host + hit.path
            findings.append(candidate)
    return findings
