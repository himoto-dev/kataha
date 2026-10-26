"""Detection probes that carry a payload but never fire one.

A reflection probe sends a marker and reads how it comes back. The marker is a
random token wrapped in angle brackets, so the answer says whether the target
encoded the brackets -- not whether a script would run. Nothing here executes,
nothing changes state, and every request is a GET.

The wrapping is the payload and the token is the handle. An alphanumeric marker
cannot be encoded, so a probe that sends only the token learns nothing: it comes
back verbatim whether the implementation escapes or not. The first version of this
module made exactly that mistake and its own test caught it.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass


def marker(prefix: str = "kataha") -> str:
    """A token that cannot occur in a page by accident."""
    return prefix + secrets.token_hex(6)


def payload(mark: str) -> str:
    """The token wrapped in the metacharacters being tested."""
    return "<" + mark + ">"


@dataclass(frozen=True)
class Reflection:
    parameter: str
    marker: str
    seen: bool
    encoded: bool
    context: str
    detail: str = ""

    @property
    def unencoded(self) -> bool:
        return self.seen and not self.encoded


def analyse(parameter: str, body: str, mark: str) -> Reflection:
    """Whether the brackets around the marker survived, and where it landed."""
    text = body or ""
    raw = payload(mark)
    escaped = raw.replace("<", "&lt;").replace(">", "&gt;")

    if raw in text:
        index = text.find(raw)
        before = text[max(0, index - 40):index]
        after = text[index + len(raw):index + len(raw) + 40]
        context = "text"
        lowered = before.lower()
        if re.search(r"(?:href|src|action)[ \t]*=[ \t]*[\"']?$", lowered):
            context = "attribute_url"
        elif re.search(r"<[a-z]+[^>]*[ \t][a-z-]+[ \t]*=[ \t]*[\"']?$", lowered):
            context = "attribute"
        elif "<script" in lowered:
            context = "script"
        elif before.rstrip().endswith("<"):
            context = "markup"
        return Reflection(parameter, mark, True, False, context,
                          "brackets survived verbatim into " + context)

    if escaped in text:
        return Reflection(parameter, mark, True, True, "encoded",
                          "brackets were escaped before output")

    if mark in text:
        return Reflection(parameter, mark, True, True, "encoded",
                          "token present but brackets were stripped")

    return Reflection(parameter, mark, False, True, "absent", "not reflected")


@dataclass(frozen=True)
class Redirect:
    parameter: str
    target: str
    location: str
    offsite: bool


def judge_redirect(parameter: str, requested: str, location: str, origin: str) -> Redirect:
    """Whether the Location carries the marker host the probe asked for.

    Leaving the origin is not the test. app.basecamp.com redirects to
    https://basecamp.com/ whatever you pass it -- a site's own apex is not an open
    redirect, and calling it one produced seven false findings in a single run.
    The test is whether the host the probe named appears in the Location.
    """
    loc = (location or "").strip()
    if not loc:
        return Redirect(parameter, requested, loc, False)
    mark_host = ""
    if requested.lower().startswith(("http://", "https://")):
        mark_host = requested.split("://", 1)[1].split("/")[0].lower()
    if mark_host:
        carried = mark_host in loc.lower()
        return Redirect(parameter, requested, loc, carried)
    host = origin.lower()
    for scheme in ("https://", "http://"):
        if host.startswith(scheme):
            host = host[len(scheme):]
    host = host.strip("/").split("/")[0]
    lowered = loc.lower()
    offsite = False
    if lowered.startswith("//"):
        offsite = lowered[2:].split("/")[0] != host
    elif lowered.startswith(("http://", "https://")):
        rest = lowered.split("://", 1)[1]
        offsite = rest.split("/")[0] != host
    return Redirect(parameter, requested, loc, offsite)


def marker_url(mark: str) -> str:
    """The value sent to a redirect parameter: a host that is not the origin."""
    return "https://" + mark + ".invalid/redirected"


def is_inert(value: str) -> bool:
    """Whether a payload is a question rather than an attack."""
    forbidden = (
        "<script",
        "javascript:",
        "onerror=",
        "onload=",
        "union select",
        "drop table",
        "sleep(",
        "benchmark(",
        "/etc/passwd",
    )
    low = (value or "").lower()
    return not any(token in low for token in forbidden)
