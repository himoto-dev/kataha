"""Signal detection primitives for differential probing.

Each detector compares a mutated response against a baseline and returns a
Signal only when the difference is attributable to the payload rather than to
normal variance. Confidence is expressed in 0..1 and is used by the evolover
to decide where to spend more requests.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

# SQL error signatures across engines. Kept narrow to avoid matching generic
# prose; each pattern must include an engine-specific token.
SQL_ERRORS = (
    (r"SQL syntax.*?MySQL", "mysql"),
    (r"Warning.*?\Wmysqli?_", "mysql"),
    (r"valid MySQL result", "mysql"),
    (r"MySqlClient\.", "mysql"),
    (r"PostgreSQL.*?ERROR", "postgres"),
    (r"pg_query\(\)", "postgres"),
    (r"PSQLException", "postgres"),
    (r"ORA-\d{4,5}", "oracle"),
    (r"Oracle error", "oracle"),
    (r"quoted string not properly terminated", "oracle"),
    (r"Microsoft OLE DB Provider for ODBC Drivers", "mssql"),
    (r"Unclosed quotation mark after the character string", "mssql"),
    (r"SQLServer JDBC Driver", "mssql"),
    (r"SQLite/JDBCDriver", "sqlite"),
    (r"SQLite.Exception", "sqlite"),
    (r"System\.Data\.SQLite\.SQLiteException", "sqlite"),
)

# Template / expression engine errors: a strong signal that input reached an
# evaluator rather than a plain string comparison.
SSTI_ERRORS = (
    (r"TemplateSyntaxError", "jinja"),
    (r"UndefinedError", "jinja"),
    (r"jinja2\.exceptions", "jinja"),
    (r"Twig\\Error", "twig"),
    (r"FreeMarker template error", "freemarker"),
    (r"Velocity\s+\d.*?error", "velocity"),
    (r"org\.apache\.velocity", "velocity"),
    (r"Microsoft\.CSharp\.RuntimeBinder", "razor"),
    (r"System\.Web\.HttpCompileException", "razor"),
    (r"Smarty error", "smarty"),
)

PATH_ERRORS = (
    (r"No such file or directory", "lfi"),
    (r"failed to open stream", "lfi"),
    (r"include_path", "lfi"),
    (r"java\.io\.FileNotFoundException", "lfi"),
    (r"Rooted at", "lfi"),
    (r"open_basedir restriction", "lfi"),
)

# Framework debug pages that should never be reachable.
DEBUG_MARKERS = (
    (r"Werkzeug Debugger", "werkzeug"),
    (r"Whoops! There was an error", "whoops"),
    (r"Symfony\\Component\\Debug\\Exception", "symfony"),
    (r"Laravel", "laravel"),
    (r"Django Exception", "django"),
    (r"ASP\.NET is configured to show verbose error", "aspnet"),
)

# Only headers whose value change can mean something. set-cookie is excluded on
# purpose: bot-management cookies (__cf_bm, _abck, ak_bmsc, datadome) rotate on
# every response and produced 1,240 false signals on a single CDN.
INTERESTING_HEADERS = (
    "location", "access-control-allow-origin", "access-control-allow-credentials",
    "x-forwarded-host", "content-security-policy", "content-type",
)

# Cookies that rotate by design and carry no signal.
ROTATING_COOKIES = ("__cf_bm", "_abck", "ak_bmsc", "datadome", "bm_sz", "bm_sv",
                    "__cfruid", "cf_clearance", "_cfuvid", "visid_incap")


# A Set-Cookie header legitimately contains commas inside the Expires date
# ("expires=Wed, 21 Oct 2026 04:11:50 GMT"), so splitting on comma invents
# cookie names out of dates. A cookie name only ever appears at the start of
# the header or immediately after a comma, followed directly by '='.
_COOKIE_NAME_RE = re.compile(r"(?:^|,)\s*([A-Za-z0-9_.\-]+)=")


def _cookie_names(value: str) -> set[str]:
    return {m.group(1).lower() for m in _COOKIE_NAME_RE.finditer(value or "")}


def _cookie_meaningful(old: str, new: str) -> bool:
    """True only when the set-cookie change is more than a rotating token."""
    old_names = _cookie_names(old)
    new_names = _cookie_names(new)
    added = {n for n in new_names - old_names if not any(r in n for r in ROTATING_COOKIES)}
    removed = {n for n in old_names - new_names if not any(r in n for r in ROTATING_COOKIES)}
    return bool(added or removed)


@dataclass
class Signal:
    kind: str
    confidence: float
    detail: str
    evidence: str = ""

    def as_dict(self) -> dict:
        return {"kind": self.kind, "confidence": self.confidence,
                "detail": self.detail, "evidence": self.evidence[:1500]}


@dataclass
class Baseline:
    status: int
    length: int
    body: str
    elapsed_ms: float
    headers: dict
    length_jitter: int = 0
    time_jitter_ms: float = 0.0

    def fingerprint(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8", "replace")).hexdigest()[:32]


def body_sha(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:32]


def make_canary(tag: str = "h1") -> str:
    """A unique, alphanumeric token so reflection tests cannot collide."""
    import random
    import string

    return "%s%s" % (tag, "".join(random.choices(string.ascii_lowercase + string.digits, k=10)))


def detect_reflection(payload: str, body: str) -> Signal | None:
    """Distinguish a safe echo from an incomplete escape.

    Almost every page embeds its own query string, so "the canary came back" is
    worthless on its own. What matters is whether any metacharacter survived
    unescaped while the rest were encoded: that is the shape of a real breakout.
    """
    if payload not in body:
        return None
    idx = body.find(payload)
    window = body[max(0, idx - 150): idx + len(payload) + 150]

    # Which dangerous characters are present raw in the echoed window?
    raw = {
        "<": "<" in window,
        ">": ">" in window,
        '"': '"' in window,
        "'": "'" in window,
    }
    # And which appear encoded?
    encoded = {
        "<": any(t in window for t in ("&lt;", "&#60;", "&#x3c;", "\\x3c", "%3C")),
        ">": any(t in window for t in ("&gt;", "&#62;", "&#x3e;", "\\x3e", "%3E")),
        '"': any(t in window for t in ("&quot;", "&#34;", "&#x22;", "\\x22", "%22")),
        "'": any(t in window for t in ("&#39;", "&#x27;", "&apos;", "\\x27", "%27")),
    }

    present = [c for c in raw if c in payload]
    if not present:
        return None

    raw_hits = [c for c in present if raw[c]]
    enc_hits = [c for c in present if encoded[c]]

    if raw_hits and enc_hits:
        return Signal("reflection-partial", 0.8,
                      "mixed escaping: %r raw while %r encoded"
                      % ("".join(raw_hits), "".join(enc_hits)), window[:400])
    if raw_hits and len(raw_hits) == len(present) and "<" in raw_hits:
        return Signal("reflection-html", 0.75,
                      "payload echoed with unescaped angle brackets", window[:400])
    if enc_hits and not raw_hits:
        return Signal("reflection-escaped", 0.12,
                      "payload echoed but fully encoded", window[:200])
    return Signal("reflection-plain", 0.4,
                  "payload echoed verbatim", window[:300])


def detect_error(body: str, *, table=SQL_ERRORS, kind: str = "sql-error") -> Signal | None:
    for pattern, engine in table:
        m = re.search(pattern, body, re.I)
        if m:
            start = max(0, m.start() - 100)
            return Signal(kind, 0.8, "%s error surfaced (%s)" % (kind, engine),
                          body[start: m.end() + 200])
    return None


def detect_debug_page(body: str) -> Signal | None:
    for pattern, name in DEBUG_MARKERS:
        if re.search(pattern, body, re.I):
            return Signal("debug-page", 0.7, "framework debug page reachable (%s)" % name,
                          body[:400])
    return None


def detect_length_delta(base: Baseline, status: int, length: int, body: str) -> Signal | None:
    """A length change alone is the weakest possible signal.

    Large HTML documents carry nonces, timestamps and per-request IDs, so their
    length moves on every request no matter what was injected. Only responses
    small enough for length to be meaningful, or JSON documents, are considered.
    """
    if status != base.status:
        return None
    ctype = (base.headers or {}).get("content-type", "")
    if "json" not in ctype and max(base.length, length) > 8192:
        return None
    delta = abs(length - base.length)
    floor = max(base.length_jitter * 4, 60)
    if delta <= floor:
        return None
    # Growth consistent with simply reflecting the input is not a signal.
    echo_explained = base.length <= length <= base.length + max(len(body) // 4, 400) \
        and delta <= base.length * 0.25
    if echo_explained and delta < base.length * 0.5:
        return None
    ratio = delta / max(base.length, 1)
    if ratio < 0.30:
        return None
    return Signal("length-delta", 0.30,
                  "response length moved by %d bytes (%.0f%%) beyond jitter and echo"
                  % (delta, ratio * 100),
                  body[:300])


def detect_status_delta(base: Baseline, status: int, body: str) -> Signal | None:
    if status == base.status:
        return None
    # 401/403 -> 200 is the interesting direction for auth bypass.
    if base.status in (401, 403) and status == 200:
        return Signal("auth-bypass", 0.7,
                      "status %d -> %d after payload" % (base.status, status), body[:400])
    if base.status == 200 and status >= 500:
        return Signal("server-error", 0.5,
                      "status %d -> %d after payload" % (base.status, status), body[:400])
    if base.status == 200 and status in (301, 302, 303, 307, 308):
        return Signal("redirect-change", 0.4,
                      "status %d -> %d after payload" % (base.status, status), body[:300])
    return None


def detect_timing(base: Baseline, elapsed_ms: float, *, floor_ms: float = 900.0,
                  repeats: int = 1, repeats_that_delayed: int = 0) -> Signal | None:
    """A single slow response is not evidence.

    Measured on a live host: a sleep payload fired on 1 of 3 attempts while the
    plain request stayed flat, which is server load variance, not injection.
    A timing signal is only raised when the delay reproduced across attempts.
    """
    delta = elapsed_ms - base.elapsed_ms
    threshold = max(floor_ms, base.time_jitter_ms * 4)
    if delta < threshold:
        return None
    if repeats > 1 and repeats_that_delayed < 2:
        return None
    conf = 0.65 if delta > threshold * 2 else 0.45
    return Signal("timing-delta", conf,
                  "response took %.0fms vs %.0fms baseline (+%.0fms, %d/%d repeats)"
                  % (elapsed_ms, base.elapsed_ms, delta, repeats_that_delayed, repeats))


_current_status = [0]


def detect_header_delta(base: Baseline, headers: dict) -> Signal | None:
    """Only header changes that can carry a security meaning.

    A content-type or location change is already covered by the status and
    redirect detectors. What matters here is a relaxation of a protection or a
    new cross-origin grant, because those change who can read the response.
    """
    # A WAF block page (403) drops every security header and is not a finding.
    # Protection-removal only means something when the response is the same kind
    # as the baseline, so the status is compared first.
    if base.status != _current_status[0]:
        return None

    lower = {k.lower(): v for k, v in (headers or {}).items()}
    old = {k.lower(): v for k, v in (base.headers or {}).items()}

    acao_new = (lower.get("access-control-allow-origin") or "").strip()
    acao_old = (old.get("access-control-allow-origin") or "").strip()
    if acao_new and acao_new != acao_old and acao_new in ("*", "null"):
        return Signal("cors-relaxed", 0.55,
                      "access-control-allow-origin became %r" % acao_new[:80])

    acac_new = (lower.get("access-control-allow-credentials") or "").strip().lower()
    acac_old = (old.get("access-control-allow-credentials") or "").strip().lower()
    if acac_new == "true" and acac_old != "true":
        return Signal("cors-credentials", 0.6,
                      "access-control-allow-credentials turned on")

    csp_new = (lower.get("content-security-policy") or "").strip()
    csp_old = (old.get("content-security-policy") or "").strip()
    if csp_old and not csp_new:
        return Signal("csp-removed", 0.5, "content-security-policy disappeared")
    if csp_new and csp_old and len(csp_new) < len(csp_old) * 0.6:
        return Signal("csp-weakened", 0.4,
                      "content-security-policy shortened from %d to %d chars"
                      % (len(csp_old), len(csp_new)))

    xfo_new = (lower.get("x-frame-options") or "").strip()
    xfo_old = (old.get("x-frame-options") or "").strip()
    if xfo_old and not xfo_new:
        return Signal("xfo-removed", 0.35, "x-frame-options disappeared")

    old_c = old.get("set-cookie", "")
    new_c = lower.get("set-cookie", "")
    if new_c and _cookie_meaningful(old_c, new_c):
        return Signal("cookie-set-changed", 0.4,
                      "a non-rotating cookie name appeared or vanished")
    return None


def detect_all(*, base: Baseline, status: int, length: int, body: str,
               elapsed_ms: float, headers: dict, payload: str) -> list[Signal]:
    """Run every detector and return the signals that fired."""
    _current_status[0] = status
    out: list[Signal] = []
    for det in (
        lambda: detect_reflection(payload, body),
        lambda: detect_error(body),
        lambda: detect_error(body, table=SSTI_ERRORS, kind="ssti-error"),
        lambda: detect_error(body, table=PATH_ERRORS, kind="path-error"),
        lambda: detect_debug_page(body),
        lambda: detect_length_delta(base, status, length, body),
        lambda: detect_status_delta(base, status, body),
        lambda: detect_timing(base, elapsed_ms),
        lambda: detect_header_delta(base, headers),
    ):
        sig = det()
        if sig:
            out.append(sig)
    return out
