"""Unauthenticated web checks that actually pay.

A single GET with no credentials can still establish three things worth money,
and all three are checks rather than attacks:

* CORS that reflects an arbitrary Origin while allowing credentials -- any site
  can then read the victim's authenticated responses.
* Secrets left in shipped JavaScript -- API keys, tokens, private keys.
* Cookie and TLS posture that turns a lesser bug into account takeover.

Every function here is pure: it takes an observation and returns candidates. The
network stays in :mod:`kataha.services.hunt`, so the rules can be tested against
recorded responses instead of against a live third party.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from kataha.core.models import Severity


@dataclass
class Observation:
    """What one request told us. The unit every rule works on."""

    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


@dataclass
class WebCandidate:
    pattern: str
    url: str
    title: str
    rationale: str
    evidence: str
    severity_hint: Severity = Severity.MEDIUM


# The origin a probe claims to come from. A host that reflects this while also
# allowing credentials is the finding; one that reflects it without credentials is
# noise, because the browser will not attach cookies.
PROBE_ORIGIN = "https://kataha-probe.invalid"


def check_cors(obs: Observation) -> list[WebCandidate]:
    """Flag an origin reflection that also permits credentials."""
    allow_origin = obs.header("access-control-allow-origin").strip()
    allow_creds = obs.header("access-control-allow-credentials").strip().lower()
    if not allow_origin:
        return []
    reflected = allow_origin == PROBE_ORIGIN or allow_origin == "*"
    if not reflected:
        return []
    if allow_origin == "*":
        # A wildcard cannot carry credentials, so it is not this bug.
        return []
    if allow_creds != "true":
        return []
    return [
        WebCandidate(
            pattern="cors_credentials_reflection",
            url=obs.url,
            title=f"CORS reflects an arbitrary Origin with credentials at {obs.url}",
            rationale=("Access-Control-Allow-Origin echoes the caller's Origin while "
                       "Access-Control-Allow-Credentials is true, so any site can read "
                       "authenticated responses from this host"),
            evidence=f"Origin: {PROBE_ORIGIN} -> ACAO: {allow_origin}, ACAC: {allow_creds}",
            severity_hint=Severity.HIGH,
        )
    ]


# Patterns are anchored on shapes that are unambiguous. A generic high-entropy
# string would match every minified bundle and produce nothing usable.
_SECRETS = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.HIGH),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.MEDIUM),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"), Severity.HIGH),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), Severity.HIGH),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"), Severity.HIGH),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), Severity.LOW),
]


# A Maps or reCAPTCHA key has to be in the page to work: it is a browser key,
# restricted by HTTP referrer on Google's side. Reporting one as a leaked secret is
# the single most common false positive in this class, so a key that appears inside
# a documented browser loader URL is not reported at all.
_BROWSER_KEY_CONTEXT = (
    "maps.googleapis.com/maps/api/js",
    "maps.google.com/maps/api/js",
    "www.google.com/recaptcha/api.js",
    "www.gstatic.com/recaptcha/",
)


def _is_browser_key(text: str, start: int) -> bool:
    window = text[max(0, start - 160) : start + 80]
    return any(marker in window for marker in _BROWSER_KEY_CONTEXT)


def scan_secrets(obs: Observation, max_hits: int = 5) -> list[WebCandidate]:
    """Report credentials embedded in a served document.

    The matched value is elided: a report has to identify the secret without
    republishing it, or the report becomes the leak.
    """
    out: list[WebCandidate] = []
    text = obs.body or ""
    if not text:
        return out
    for name, rx, severity in _SECRETS:
        for m in rx.finditer(text):
            value = m.group(0)
            if name in ("google_api_key", "recaptcha_site_key") and _is_browser_key(text, m.start()):
                continue
            # A matched shape is not a matched secret. 108 public .env files
            # produced two ghp_/private-key matches and both were stand-ins.
            if looks_like_placeholder(value):
                continue
            _ls = text.rfind(chr(10), 0, m.start()) + 1
            _le = text.find(chr(10), m.end())
            if looks_like_placeholder(text[_ls:_le if _le > 0 else len(text)]):
                continue
            # A PEM placeholder is not on the header line. OVH's SSL guide has
            # '-----BEGIN PRIVATE KEY-----' then 'XXXXX The Private Key XXXXX',
            # and venom's README has a bare '...'. Both matched this rule and
            # neither is a key.
            if 'PRIVATE KEY' in value:
                _body = text[m.end():m.end() + 400].split('-----END')[0]
                if _body.strip() in ('...', '') or looks_like_placeholder(_body):
                    continue
            redacted = _redact(value)
            out.append(
                WebCandidate(
                    pattern="exposed_secret",
                    url=obs.url,
                    title=f"{name} served in the page at {obs.url}",
                    rationale=("a credential-shaped literal is shipped to the client, "
                               "where anyone can read it"),
                    evidence=f"{name}: {redacted}",
                    severity_hint=severity,
                )
            )
            if len(out) >= max_hits:
                return out
    return out


# A base64 blob assigned to a name that says it is a credential. The encoding is
# not protection: it decodes to <id>:<secret>, which is exactly the shape of an
# Elasticsearch or Basic-auth API key pair. docs.gitlab.com ships one in a plain
# <script> tag next to its search index name.
_B64_CRED = re.compile(
    r"(?P<name>[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASS|PWD|CREDENTIAL)[A-Za-z0-9_]*)"
    r"\s*[:=]\s*[\"'](?P<blob>[A-Za-z0-9+/]{24,}={0,2})[\"']",
    re.I,
)


def scan_encoded_credentials(obs: Observation, max_hits: int = 3) -> list[WebCandidate]:
    """Flag a base64 value that decodes to a credential pair.

    Only reported when the decoded form really is <id>:<secret>, because a
    base64 blob that decodes to a sentence is a data URI or a hash, not a key.
    """
    import base64

    out: list[WebCandidate] = []
    for m in _B64_CRED.finditer(obs.body or ""):
        blob = m.group("blob")
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
        except Exception:
            continue
        if b":" not in raw:
            continue
        left, right = raw.split(b":", 1)
        if not (8 <= len(left) <= 64 and 8 <= len(right) <= 128):
            continue
        if not all(32 <= c < 127 for c in raw):
            continue
        out.append(
            WebCandidate(
                pattern="exposed_credential_pair",
                url=obs.url,
                title=("base64 credential pair " + m.group("name") + " served at " + obs.url),
                rationale=("the value decodes to <id>:<secret>, so anyone reading the "
                           "page holds a usable credential pair; validity is not tested "
                           "here and must not be tested without authorisation"),
                evidence=(m.group("name") + " = <base64 of " + str(len(left)) + "-char id>:"
                          + "<" + str(len(right)) + "-char secret>"),
                severity_hint=Severity.HIGH,
            )
        )
        if len(out) >= max_hits:
            return out
    return out


def _redact(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "*" * max(1, len(value) - 2)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def check_cookies(obs: Observation) -> list[WebCandidate]:
    """Flag session cookies that a network attacker could use.

    Only cookies that look like session cookies are considered; a tracking cookie
    without Secure is not a finding.
    """
    raw = obs.header("set-cookie")
    if not raw:
        return []
    low = raw.lower()
    if "secure" in low and "httponly" in low and "samesite" in low:
        return []
    looks_session = any(token in low for token in ("session", "sess", "auth", "token", "sid"))
    if not looks_session:
        return []
    missing = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() not in low]
    if not missing:
        return []
    return [
        WebCandidate(
            pattern="weak_cookie",
            url=obs.url,
            title=(
                f"Session cookie at {obs.url} is missing "
                + ", ".join(missing)
            ),
            rationale="a session cookie without these attributes is easier to steal or replay",
            evidence=raw[:160],
            severity_hint=Severity.LOW,
        )
    ]




# --- subdomain takeover ----------------------------------------------------

# A takeover is visible in one response: the host resolves, but what answers is
# the provider saying "no such bucket / no such site". These signatures are the
# unambiguous ones. A generic 404 is deliberately absent: almost every host 404s,
# and a finding that fires on every host is worthless.
_TAKEOVER_SIGNATURES = [
    ("aws_s3", "nosuchbucket"),
    ("aws_s3", "the specified bucket does not exist"),
    ("github_pages", "there isn't a github pages site here"),
    ("heroku", "no such app"),
    ("heroku", "there is no app configured at that hostname"),
    ("shopify", "sorry, this shop is currently unavailable"),
    ("fastly", "fastly error: unknown domain"),
    ("pantheon", "the gods are wise, but do not know of the site"),
    ("tumblr", "there's nothing here"),
    ("surge", "project not found"),
    ("bitbucket", "repository not found"),
    ("helpscout", "no settings were found for this company"),
    ("zendesk", "help center closed"),
    ("readme", "project doesnt exist"),
]


def check_takeover(obs: Observation) -> list[WebCandidate]:
    """Flag a host that is answered by an unclaimed third-party resource.

    Only the body is inspected. A real takeover decision also wants the CNAME
    target, which needs DNS; that step is separate, and its absence here is
    stated rather than hidden.
    """
    body = (obs.body or "").lower()
    if not body:
        return []
    for provider, marker in _TAKEOVER_SIGNATURES:
        if marker not in body:
            continue
        return [
            WebCandidate(
                pattern="subdomain_takeover",
                url=obs.url,
                title=f"{obs.url} looks like an unclaimed {provider} resource",
                rationale=("the body carries the provider's unclaimed-resource message, "
                           "so whoever claims that resource controls this host"),
                evidence=f"matched {provider}: {marker!r}",
                severity_hint=Severity.HIGH,
            )
        ]
    return []

def analyse(obs: Observation) -> list[WebCandidate]:
    """Run every unauthenticated rule against one observation."""
    out: list[WebCandidate] = []
    out.extend(check_cors(obs))
    out.extend(scan_secrets(obs))
    out.extend(check_cookies(obs))
    out.extend(check_takeover(obs))
    out.extend(scan_encoded_credentials(obs))
    return out

def applicable_rules(obs: Observation) -> list[str]:
    """Which rules this observation could possibly have fired.

    A rule that cannot fire is not a rule that passed. Eight hosts scanned with five
    rules returned zero candidates, and that zero said nothing until the denominators
    were counted: a host that sets no cookie cannot fail the cookie rule, and calling
    it clean would be an empty search read as an absent feature.

    Returns the names of the rules whose preconditions the observation satisfies.
    """
    out: list[str] = []
    # CORS needs the response to have looked at the Origin we sent.
    if obs.header("access-control-allow-origin") or obs.header("access-control-allow-credentials"):
        out.append("cors")
    # Cookies need a cookie to judge.
    if obs.header("set-cookie"):
        out.append("cookies")
    # Secret scanning needs a document with something in it.
    if len(obs.body) >= 512:
        out.append("secrets")
    # Takeover needs a body long enough to carry the error shape.
    if obs.body:
        out.append("takeover")
    # Encoded credentials need a base64-shaped run of the right length.
    import re as _re
    if _re.search(r"[A-Za-z0-9+/]{16,}={0,2}", obs.body):
        out.append("encoded")
    return out


_PLACEHOLDER_RUN = re.compile(r'(.)\1{5,}')
_PLACEHOLDER_WORDS = (
    'xxxx', 'your_', 'your-', 'changeme', 'placeholder', 'example',
    'dummy', 'redacted', 'todo', 'fixme', 'somevery', '####', '***',
    '<your', '${', '{{',
)


def looks_like_placeholder(raw: str) -> bool:
    """Whether a matched secret is a stand-in rather than a credential.

    `scan_secrets` matches a shape. A `.env.example` full of
    `ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` matches the GitHub-token shape
    perfectly and is worth nothing. Across 108 public .env files this rule
    produced two candidates and both were placeholders, which is a 100% false
    positive rate on that population.
    """
    low = raw.lower()
    if any(w in low for w in _PLACEHOLDER_WORDS):
        return True
    body = low.split(':', 1)[-1].strip().strip('"' + "'")
    # A run of six or more identical characters is filler, not entropy.
    return bool(_PLACEHOLDER_RUN.search(body))
