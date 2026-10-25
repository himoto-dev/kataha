"""Record what a single response says about a host's posture.

Every check here reads one response and nothing else: no extra paths, no payloads,
no repeated requests. That keeps the cost to one request per asset and keeps the
engine's footprint inside what a programme expects from a researcher reading a page.

Findings from this layer are usually informational. Bounty programmes exclude most
of them by name, so the point is not to produce a list of missing headers; it is to
measure which observations survive the programme's own exclusions before anyone
spends time writing them up.
"""

from __future__ import annotations

import re
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
)


@dataclass
class Posture:
    host: str
    status: int | None = None
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[dict] = field(default_factory=list)
    missing_headers: list[str] = field(default_factory=list)
    insecure_cookies: list[str] = field(default_factory=list)
    tls_issuer: str = ""
    tls_expires: str = ""
    tls_version: str = ""
    server: str = ""
    powered_by: str = ""
    error: str = ""

    def observations(self) -> list[tuple[str, str, str]]:
        """(code, severity, detail) for everything worth reporting."""
        out: list[tuple[str, str, str]] = []
        for name in self.missing_headers:
            out.append(("missing_" + name.replace("-", "_"), "info", name + " absent"))
        for detail in self.insecure_cookies:
            out.append(("cookie_flag", "low", detail))
        if self.powered_by:
            out.append(("version_disclosure", "info", "X-Powered-By: " + self.powered_by))
        if self.server and re.search(r"\d+\.\d+", self.server):
            out.append(("version_disclosure", "info", "Server: " + self.server))
        if self.tls_version and self.tls_version in ("TLSv1", "TLSv1.1"):
            out.append(("old_tls", "medium", self.tls_version))
        return out


def observe(host: str, timeout: float = 15.0, user_agent: str | None = None) -> Posture:
    """One GET, one handshake, and everything they disclose."""
    import urllib.error
    import urllib.request

    posture = Posture(host=host)
    # A programme may require the request to identify itself. Using the default
    # name where a policy names another is a compliance failure on every probe.
    agent = user_agent or "kataha/0.1 (research; single request)"
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    request = urllib.request.Request(
        "https://" + host + "/",
        headers={
            "User-Agent": agent,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            posture.status = response.status
            posture.url = response.geturl()
            posture.headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
            posture.cookies = _cookies(response.headers.get_all("Set-Cookie") or [])
            _tls(posture)
    except urllib.error.HTTPError as exc:
        posture.status = exc.code
        posture.headers = {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}
        posture.cookies = _cookies((exc.headers or {}).get_all("Set-Cookie") or [])
    except Exception as exc:
        posture.error = type(exc).__name__ + ": " + str(exc)[:80]
        return posture

    posture.server = posture.headers.get("server", "")
    posture.powered_by = posture.headers.get("x-powered-by", "")
    posture.missing_headers = [h for h in SECURITY_HEADERS if h not in posture.headers]
    posture.insecure_cookies = _cookie_problems(posture.cookies)
    return posture


def _cookies(raw: list[str]) -> list[dict]:
    out = []
    for line in raw:
        parts = [p.strip() for p in line.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0]
        flags = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        attrs = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
        out.append(
            {"name": name, "flags": flags, "samesite": attrs.get("samesite", "")}
        )
    return out


def _cookie_problems(cookies: list[dict]) -> list[str]:
    """Only the flags a reader would call a defect, not every deviation."""
    problems = []
    for cookie in cookies:
        name = cookie["name"]
        issues = []
        if "secure" not in cookie["flags"]:
            issues.append("no Secure")
        if "httponly" not in cookie["flags"]:
            issues.append("no HttpOnly")
        if not cookie["samesite"]:
            issues.append("no SameSite")
        if issues:
            problems.append(name + ": " + ", ".join(issues))
    return problems


def _tls(posture: Posture) -> None:
    import socket

    try:
        context = ssl.create_default_context()
        with socket.create_connection((posture.host, 443), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname=posture.host) as sock:
                posture.tls_version = sock.version() or ""
                cert = sock.getpeercert() or {}
                posture.tls_expires = cert.get("notAfter", "")
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                posture.tls_issuer = str(issuer.get("organizationName") or "")
    except Exception:
        return
