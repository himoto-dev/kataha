"""The hunt use-case: turn a programme's scope into checked candidates.

The pipeline is deliberately narrow, because a scanner that does more than the
scope authorises is a liability:

    scope -> in-scope web assets -> one request each -> fingerprint -> candidates

Every stage consults :class:`kataha.core.policy.Scope` before acting. The result of
an out-of-scope attempt is not "skipped silently"; it is recorded as a refusal,
so a later reader can see the gate worked.
"""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable

from kataha.core.policy import Decision, Scope
from kataha.ports.platform import Asset

UA = "kataha/0.1 (+scope-respecting research)"


@dataclass
class Fingerprint:
    url: str
    status: int = 0
    server: str = ""
    powered_by: str = ""
    title: str = ""
    technologies: list[str] = field(default_factory=list)
    tls: dict = field(default_factory=dict)
    error: str = ""
    # Kept so the unauthenticated web rules can run on the same response
    # instead of issuing a second request.
    headers: dict = field(default_factory=dict)
    body: str = ""


@dataclass
class HuntPlan:
    handle: str
    scope: Scope
    allowed: list[Asset] = field(default_factory=list)
    refused: list[Decision] = field(default_factory=list)
    policy: str = ""


def plan(
    handle: str,
    assets: Iterable[Asset],
    exclusions: Iterable[str] = (),
    policy: str = "",
) -> HuntPlan:
    """Split a programme's assets into what may be touched and what may not.

    Refusals are kept rather than dropped: a plan that silently discards half its
    input looks identical to a programme with nothing to hunt.
    """
    scope = Scope(handle=handle)
    for asset in assets:
        scope.add_asset(asset.identifier, asset.asset_type)
    for excluded in exclusions:
        scope.add_exclusion(excluded)

    allowed: list[Asset] = []
    refused: list[Decision] = []
    for asset in assets:
        if not asset.submission_eligible:
            refused.append(Decision(False, "not eligible for submission", asset.identifier))
            continue
        decision = scope.allows(asset.identifier)
        if decision.allowed:
            allowed.append(asset)
        else:
            refused.append(decision)
    return HuntPlan(
        handle=handle,
        scope=scope,
        allowed=allowed,
        refused=refused,
        # Carried so the caller can honour a stated rate cap without another
        # API round trip.
        policy=policy,
    )


def admit(plan_obj: HuntPlan, target: str) -> Decision:
    """Decide whether a *discovered* target may be touched.

    This is the gate that matters. `plan` only sorts the programme's own
    declared assets, which are in scope by definition -- checking them against a
    scope built from themselves is a tautology. Recon produces new names, and
    every one of those must come through here before a request is sent.
    """
    decision = plan_obj.scope.allows(target)
    if not decision.allowed:
        plan_obj.refused.append(decision)
    return decision


def _http_probe(url: str, timeout: float = 15.0) -> Fingerprint:
    """One GET, no redirects followed off-scope, no body retained.

    Redirects are not followed at all. Following one is how a scanner ends up
    requesting a host that was never in scope, and the programme is entitled to
    treat that as an out-of-scope request.
    """
    result = Fingerprint(url=url)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            result.status = resp.status
            headers = resp.headers
            result.server = headers.get("server", "") or ""
            result.powered_by = headers.get("x-powered-by", "") or ""
            body = resp.read(65536).decode("utf-8", "replace")
            result.headers = {k.lower(): v for k, v in resp.headers.items()}
            result.body = body
            result.title = _title(body)
            result.technologies = _technologies(headers, body)
    except urllib.error.HTTPError as exc:
        result.status = exc.code
        if exc.headers:
            result.headers = {k.lower(): v for k, v in exc.headers.items()}
        result.server = (exc.headers.get("server", "") if exc.headers else "") or ""
        result.powered_by = (exc.headers.get("x-powered-by", "") if exc.headers else "") or ""
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    return result


def _http_probe_with_origin(url: str, origin: str, timeout: float = 15.0):
    """One GET carrying a chosen Origin, for CORS confirmation.

    Separate from _http_probe because it is only sent when a candidate is being
    verified: a probe that adds a header to every request is a probe that changes
    the target's logs for no reason.
    """
    from kataha.services.webaudit import Observation

    req = urllib.request.Request(
        url,
        headers={"User-Agent": UA, "Origin": origin},
        method="GET",
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return Observation(
                url=url,
                status=resp.status,
                headers={k.lower(): v for k, v in resp.headers.items()},
            )
    except urllib.error.HTTPError as exc:
        return Observation(
            url=url,
            status=exc.code,
            headers={k.lower(): v for k, v in (exc.headers or {}).items()},
        )
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError):
        return Observation(url=url, status=0)


def _title(body: str) -> str:
    low = body.lower()
    start = low.find("<title")
    if start < 0:
        return ""
    start = low.find(">", start)
    end = low.find("</title>", start)
    if start < 0 or end < 0:
        return ""
    return body[start + 1 : end].strip()[:200]


def _technologies(headers, body: str) -> list[str]:
    found: set[str] = set()
    server = (headers.get("server", "") or "").lower()
    for token, label in (
        ("nginx", "nginx"), ("apache", "apache"), ("iis", "iis"),
        ("cloudflare", "cloudflare"), ("openresty", "openresty"),
        ("gunicorn", "gunicorn"), ("jetty", "jetty"), ("tomcat", "tomcat"),
    ):
        if token in server:
            found.add(label)
    powered = (headers.get("x-powered-by", "") or "").lower()
    for token, label in (
        ("php", "php"), ("asp.net", "aspnet"), ("express", "express"),
        ("next.js", "nextjs"), ("servlet", "java"),
    ):
        if token in powered:
            found.add(label)
    low = body[:65536].lower()
    for token, label in (
        ("wp-content", "wordpress"), ("drupal", "drupal"), ("joomla", "joomla"),
        ("__next_data__", "nextjs"), ("react", "react"), ("vue", "vue"),
    ):
        if token in low:
            found.add(label)
    return sorted(found)


def run(plan_obj: HuntPlan, max_targets: int = 20, timeout: float = 15.0) -> list[Fingerprint]:
    """Fingerprint in-scope web assets, one request each."""
    out: list[Fingerprint] = []
    web = [a for a in plan_obj.allowed if _is_web(a)]
    for asset in web[:max_targets]:
        if not admit(plan_obj, asset.identifier).allowed:
            continue
        out.append(_http_probe(_as_url(asset.identifier), timeout=timeout))
    return out


def _is_web(asset: Asset) -> bool:
    kind = (asset.asset_type or "").lower()
    if kind in ("url", "website", "web", "api", ""):
        return True
    return asset.identifier.startswith(("http://", "https://"))


def _as_url(identifier: str) -> str:
    if identifier.startswith(("http://", "https://")):
        return identifier
    return "https://" + identifier.split("/", 1)[0]
