"""Ask whether a path exists, without trusting the status code.

Two hosts from the same programme answered differently in the same round:

    api.superdrug.com          baseline 404, 9 bytes, "Not found"
    videogp-api.superdrug.com  baseline 404, 0 bytes, no content type

On the first, /api/v1 returned 403 with an "Access Denied" page of its own and is a
real route. On the second, nothing differed from the baseline and nothing was found.
A status-only check would have reported both hosts the same way.

The probe is deliberately small: one baseline request plus whatever paths the caller
names, one at a time. It is a question about specific paths, not a directory search.
"""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass, field

from kataha.services.soft404 import baseline_path, judge
from kataha.services.survey import classify

UA = "kataha/0.1 (research; single request per path)"


@dataclass
class Route:
    path: str
    status: int | None
    exists: bool
    reason: str
    similarity: float = 0.0
    content_type: str = ""
    snippet: str = ""
    # What the response said about the path, as distinct from what the status said
    # about the request. A WAF refusal is not a route.
    response_class: str = ""


@dataclass
class ProbeResult:
    host: str
    baseline_status: int | None = None
    baseline_bytes: int = 0
    routes: list[Route] = field(default_factory=list)
    error: str = ""

    @property
    def found(self) -> list[Route]:
        return [r for r in self.routes if r.exists]


def _fetch(host: str, path: str, limit: int = 12000, timeout: float = 20.0):
    import urllib.error
    import urllib.request

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(
        "https://" + host + path,
        headers={"User-Agent": UA, "Accept": "application/json, text/html, */*"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return (
                response.status,
                response.read(limit).decode("utf-8", "replace"),
                {str(k): str(v) for k, v in response.headers.items()},
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(limit).decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, body, {str(k): str(v) for k, v in (exc.headers or {}).items()}
    except Exception as exc:
        return None, type(exc).__name__, {}


def probe(host: str, paths: list[str], delay: float = 1.0,
          user_agent: str | None = None) -> ProbeResult:
    """One baseline plus one request per path, paced."""
    global UA
    if user_agent:
        UA = user_agent
    result = ProbeResult(host=host)
    marker = baseline_path()
    status, body, _ = _fetch(host, marker)
    if status is None:
        result.error = "baseline failed: " + str(body)[:60]
        return result
    result.baseline_status = status
    result.baseline_bytes = len(body)

    # The site's own front page. On a single-page application every client route
    # answers with this exact document, so a 200 that reproduces it is a route the
    # browser renders, not an endpoint the server serves. Without this, a 404
    # baseline makes every client route look like a finding -- which is what
    # happened to /activate on www.superdrugmobile.com.
    shell_status, shell_body, _ = _fetch(host, "/")
    if shell_status is None:
        shell_body = ""

    for path in paths:
        if path != marker:
            time.sleep(delay)
        code, payload, headers = _fetch(host, path)
        text = payload if isinstance(payload, str) else ""
        verdict = judge(path, code, text, body, shell_body=shell_body)
        edge_class = classify(code, headers, text)
        exists = verdict.exists
        reason = verdict.reason
        # A refusal that carries edge markers says the request was stopped, not that
        # the route is there. api.superdrug.com answered 403 on /api/v1 during a
        # burst and 404 on the same path a minute later, so the 403 was the edge
        # reacting and the 404 was the truth.
        if edge_class == "blocked":
            exists = False
            reason = "blocked by an edge, unassessed"
        result.routes.append(
            Route(
                path=path,
                status=code,
                exists=exists,
                reason=reason,
                similarity=verdict.similarity,
                content_type=headers.get("Content-Type", "")[:60],
                snippet=" ".join((payload or "").split())[:60] if isinstance(payload, str) else "",
                response_class=edge_class,
            )
        )
    return result


def summarise(results: list[ProbeResult]) -> dict:
    return {
        "hosts": len(results),
        "paths": sum(len(r.routes) for r in results),
        "found": sum(len(r.found) for r in results),
        "errors": [r.error for r in results if r.error],
    }
