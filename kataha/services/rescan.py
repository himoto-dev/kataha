"""Re-scan for the classes the earlier tool already found once.

The ledger in reports/findings.md records what was found before this engine
existed. Five of those classes are checkable with one unauthenticated request and
no payload, so they can be asked again of every host in scope:

- a filesystem path or a stack trace in a response body (finding #54)
- a WordPress version below the supported floor (finding #40)
- display_errors left on in production (finding #40)
- TRACE advertised in an Allow header (finding #9)
- an Access-Control-Allow-Origin wildcard paired with credentials (finding #21)
- an unauthenticated JSON list of users (finding #25)

Every check reads a body or a header that a normal visit already returns. Nothing
here sends a payload, guesses a name, or repeats a request.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

# A path that only a server's own error message would contain.
_PATH = re.compile(
    r"(?:/var/www/|/home/[A-Za-z0-9_.-]+/|/usr/local/(?:apache|nginx)/|"
    r"C:\\inetpub\\|C:\\xampp\\|/srv/www/|/opt/lampp/)"
    r"[A-Za-z0-9_./\\-]{0,80}",
    re.I,
)
# PHP and Python both print this shape when they fail with errors enabled.
_STACK = re.compile(
    r"(?:on line \d+|in <b>|Traceback \(most recent call last\)|"
    r"Fatal error:|Warning: .{0,60} in /)"
)
_WP_GENERATOR = re.compile(r"WordPress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I)
# Only files that ship with the core and are versioned with it. A page also offers
# jquery 3.7.1, jquery-migrate 3.4.1, jquery-ui 1.14.2, imagesloaded 5.0.0 and
# dist/i18n 1, and none of those numbers says anything about the WordPress release.
# onlinepharmacy.superdrug.com was reported as WordPress 3.5.1 on exactly that
# mistake: a plugin's version read as the core's.
_WP_CORE_ASSET = re.compile(
    r"/wp-includes/(?:js/)?(?:wp-emoji-release|wp-embed)\.min\.js[?&]ver="
    r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
)

# The floor below which WordPress no longer receives security releases. It is a
# floor, not a CVE claim: a version under it is worth a look, not a finding.
WORDPRESS_FLOOR = (6, 4)


@dataclass
class Observation:
    code: str
    severity: str
    detail: str
    evidence: str = ""


@dataclass
class Rescan:
    host: str
    status: int | None = None
    observations: list[Observation] = field(default_factory=list)
    error: str = ""

    @property
    def interesting(self) -> list[Observation]:
        return [o for o in self.observations if o.severity != "info"]


def version_tuple(text: str):
    parts = (text or "").split(".")
    out = []
    for part in parts:
        digits = "".join(ch for ch in part if ch.isdigit())
        if not digits:
            break
        out.append(int(digits))
    return tuple(out)


def wordpress_version(body: str) -> str:
    match = _WP_GENERATOR.search(body or "")
    if match:
        return match.group(1)
    match = _WP_CORE_ASSET.search(body or "")
    return match.group(1) if match else ""


def find_path_disclosure(body: str) -> str:
    text = body or ""
    match = _PATH.search(text)
    if not match:
        return ""
    start = max(0, match.start() - 40)
    return "".join(text[start:match.end() + 40].split())[:180]


def find_stack_trace(body: str) -> str:
    text = body or ""
    match = _STACK.search(text)
    if not match:
        return ""
    start = max(0, match.start() - 60)
    return "".join(text[start:match.end() + 80].split())[:180]


def users_in_json(body: str) -> int:
    """How many user-shaped records an unauthenticated body hands over."""
    try:
        data = json.loads(body or "")
    except Exception:
        return 0
    rows = data if isinstance(data, list) else None
    if rows is None and isinstance(data, dict):
        for key in ("users", "items", "data", "results"):
            if isinstance(data.get(key), list):
                rows = data[key]
                break
    if not rows:
        return 0
    shaped = 0
    for row in rows[:200]:
        if not isinstance(row, dict):
            continue
        keys = {str(k).lower() for k in row}
        if keys & {"email", "username", "user_name", "login", "mail"} and keys & {
            "id", "name", "user_id", "uid"
        }:
            shaped += 1
    return shaped


def inspect(host: str, status, headers: dict, body: str) -> Rescan:
    """Every documented class that one response can answer."""
    result = Rescan(host=host, status=status)
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}

    path = find_path_disclosure(body)
    if path:
        result.observations.append(Observation(
            "path_disclosure", "medium", "filesystem path in the response", path))

    trace = find_stack_trace(body)
    if trace:
        result.observations.append(Observation(
            "stack_trace", "medium", "error detail in the response", trace))

    version = wordpress_version(body)
    if version:
        parsed = version_tuple(version)
        severity = "info"
        note = "WordPress " + version
        if parsed and parsed < WORDPRESS_FLOOR:
            severity = "medium"
            note += " (below the supported floor)"
        result.observations.append(Observation(
            "wordpress_version", severity, note, version))

    allow = lower.get("allow", "")
    if allow and "TRACE".lower() in allow.lower():
        result.observations.append(Observation(
            "trace_advertised", "low", "Allow advertises TRACE", allow[:80]))

    acao = lower.get("access-control-allow-origin", "")
    acac = lower.get("access-control-allow-credentials", "")
    if acao.strip() == "*" and acac.strip().lower() == "true":
        result.observations.append(Observation(
            "acao_wildcard_credentials", "low",
            "wildcard origin with credentials", acao + " / " + acac))

    if "json" in lower.get("content-type", ""):
        count = users_in_json(body)
        if count >= 3:
            result.observations.append(Observation(
                "user_enumeration", "medium",
                f"{count} user-shaped records without authentication", str(count)))

    return result


def summarise(results: list[Rescan]) -> dict:
    codes: dict[str, int] = {}
    for result in results:
        for observation in result.observations:
            codes[observation.code] = codes.get(observation.code, 0) + 1
    return {
        "hosts": len(results),
        "with_observations": sum(1 for r in results if r.observations),
        "interesting": sum(len(r.interesting) for r in results),
        "codes": dict(sorted(codes.items(), key=lambda kv: -kv[1])),
    }
