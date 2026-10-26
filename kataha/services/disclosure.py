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


def _fetch(host: str, path: str, limit: int = 20000, timeout: float = 20.0,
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


def looks_like(kind: str, payload: str) -> bool:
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
        try:
            data = _json.loads(payload)
        except Exception:
            return False
        return isinstance(data, dict) and ("mappings" in data or "sources" in data)
    if kind == "env_file":
        lines = [l for l in payload.splitlines() if l.strip() and not l.strip().startswith("#")]
        return any("=" in l for l in lines) and not text.startswith("<")
    if kind == "git_config":
        return "[core]" in payload
    if kind == "framework_config":
        return text.startswith(("{", "<", "["))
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
    if path in ("/config.json", "/appsettings.json", "/web.config"):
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
    status, body, _, _ = _fetch(host, marker, user_agent=user_agent)
    if status is None:
        result.error = "baseline failed: " + str(body)[:60]
        return result
    baseline = body

    targets: list[str] = []
    status_root, html, _, _ = _fetch(host, "/", user_agent=user_agent)
    result.checked += 1
    time.sleep(delay)
    if include_source_maps and status_root == 200:
        for src in script_urls(html):
            targets.append(src + ".map")
    targets.extend(paths if paths is not None else CONVENTIONAL)

    for path in targets:
        code, payload, headers, _ = _fetch(host, path, user_agent=user_agent)
        result.checked += 1
        verdict = judge(path, code, payload, baseline)
        edge = classify(code, headers, payload)
        kind = _kind_for(path)
        if verdict.exists and edge != "blocked" and not looks_like(kind, payload):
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
