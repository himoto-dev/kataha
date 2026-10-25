"""Determine where a parameter's value lands in the response.

Sending an XSS payload to a parameter that is only ever used in a SQL query is
wasted effort, and sending a SQL payload into an HTML attribute proves nothing.
This module locates the reflected value and classifies the surrounding context,
so only payloads that can actually demonstrate something are sent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

# Contexts a reflected value can land in.
HTML_TEXT = "html-text"
HTML_ATTR_DQ = "html-attr-double-quoted"
HTML_ATTR_SQ = "html-attr-single-quoted"
HTML_ATTR_BARE = "html-attr-unquoted"
SCRIPT_BLOCK = "script-block"
SCRIPT_STRING_DQ = "script-string-double"
SCRIPT_STRING_SQ = "script-string-single"
JSON_VALUE = "json-value"
URL_ATTR = "url-attribute"
CSS_BLOCK = "css-block"
HTML_COMMENT = "html-comment"
UNKNOWN = "unknown"

# Which payload families can demonstrate something in each context.
PAYLOADS_FOR_CONTEXT = {
    HTML_TEXT: ("canary", "ssti-math"),
    HTML_ATTR_DQ: ("canary", "attr-break-dq"),
    HTML_ATTR_SQ: ("canary", "attr-break-sq"),
    HTML_ATTR_BARE: ("canary", "attr-break-bare"),
    SCRIPT_BLOCK: ("canary", "script-break"),
    SCRIPT_STRING_DQ: ("canary", "script-break-dq"),
    SCRIPT_STRING_SQ: ("canary", "script-break-sq"),
    JSON_VALUE: ("canary",),
    URL_ATTR: ("canary", "open-redirect"),
    CSS_BLOCK: ("canary",),
    HTML_COMMENT: ("canary", "comment-break"),
    UNKNOWN: ("canary",),
}

# Contexts where an injection into a backend query is plausible.
SQL_CONTEXTS = (HTML_TEXT, UNKNOWN)


@dataclass
class ContextHit:
    context: str
    index: int
    window: str
    confidence: float = 0.5

    def as_dict(self) -> dict:
        return {"context": self.context, "index": self.index,
                "window": self.window[:200], "confidence": self.confidence}


def _context_at(body: str, idx: int) -> tuple[str, float]:
    """Classify the syntactic context at a byte offset."""
    before = body[max(0, idx - 400): idx]
    after = body[idx: idx + 400]
    low_before = before.lower()

    # Inside an HTML comment?
    if low_before.rfind("<!--") > low_before.rfind("-->"):
        return HTML_COMMENT, 0.7

    # Inside a script block?
    if low_before.rfind("<script") > low_before.rfind("</script"):
        # Within the script, is the value inside a quoted string?
        seg = before[low_before.rfind("<script"):]
        dq = seg.count('"') % 2 == 1
        sq = seg.count("'") % 2 == 1
        if dq:
            return SCRIPT_STRING_DQ, 0.7
        if sq:
            return SCRIPT_STRING_SQ, 0.7
        return SCRIPT_BLOCK, 0.6

    # Inside a style block?
    if low_before.rfind("<style") > low_before.rfind("</style"):
        return CSS_BLOCK, 0.6

    # Inside a tag? Look for the nearest unmatched '<'.
    lt = before.rfind("<")
    gt = before.rfind(">")
    if lt > gt:
        tag = before[lt:]
        # Find the attribute whose quoted value contains our offset.
        # The tag text ends inside the value, so the attribute name sits before
        # the opening quote rather than at the end of the string.
        url_attr = re.search(r"\b(href|src|action|formaction|poster)\s*=\s*[\"']?[^\"']*$",
                             tag, re.I)
        m = re.search(r'=\s*"([^"]*)$', tag)
        if m:
            return (URL_ATTR, 0.8) if url_attr else (HTML_ATTR_DQ, 0.8)
        m = re.search(r"=\s*'([^']*)$", tag)
        if m:
            return (URL_ATTR, 0.8) if url_attr else (HTML_ATTR_SQ, 0.8)
        m = re.search(r"=\s*([^\s\"'>]+)$", tag)
        if m:
            # An href/src value means a URL context.
            if re.search(r"\b(href|src|action|formaction)\s*=", tag, re.I):
                return URL_ATTR, 0.7
            return HTML_ATTR_BARE, 0.6
        return HTML_ATTR_BARE, 0.4

    # JSON string value?
    if re.search(r'"\s*:\s*"[^"]*$', before):
        return JSON_VALUE, 0.6

    return HTML_TEXT, 0.5


# A page that embeds its own URL (analytics, ad ref=, canonical, og:url) makes
# every parameter look reflected. Those occurrences prove nothing about the
# parameter, so they are excluded before a sink is chosen.
# A page that embeds its own URL makes every parameter look reflected. The
# common shapes are analytics ref=, canonical/og:url, and a hidden return_to
# input holding the full current URL. All of them reproduce the request URL
# verbatim, so the tell is that the surrounding text contains the host or a
# "?param=" pair rather than the marker alone.
SELF_REF_MARKERS = (
    "ref=", "referrer", "canonical", "og:url", "twitter:url",
    "document.location", "window.location", "location.href", "self.location",
    'name="return_to"', "name='return_to'", "return_to", "redirect_uri",
)


def _is_self_reference(window: str, value: str) -> bool:
    low = window.lower()
    if any(m in low for m in SELF_REF_MARKERS):
        return True
    # A query-string echo: the window contains "?<something>=<value>", meaning
    # the page reproduced the whole request line, not just the value.
    if re.search(r"\?[a-z0-9_\-\[\]]{1,40}=" + re.escape(value.lower()), low):
        return True
    return False


def locate(body: str, value: str, *, max_hits: int = 8,
           skip_self_reference: bool = True) -> list[ContextHit]:
    """Find where the value appears, ignoring the page echoing its own URL."""
    if not value or not body:
        return []
    hits: list[ContextHit] = []
    skipped = 0
    start = 0
    while True:
        idx = body.find(value, start)
        if idx < 0:
            break
        window = body[max(0, idx - 160): idx + 220]
        if skip_self_reference and _is_self_reference(window, value):
            skipped += 1
            start = idx + max(len(value), 1)
            continue
        ctx, conf = _context_at(body, idx)
        hits.append(ContextHit(ctx, idx, window, conf))
        if len(hits) >= max_hits:
            break
        start = idx + max(len(value), 1)
    return hits


def dominant(hits: Iterable[ContextHit]) -> tuple[str, float]:
    """The context most likely to be the real sink."""
    hits = list(hits)
    if not hits:
        return UNKNOWN, 0.0
    # Prefer the highest-confidence hit; ties go to the earliest occurrence.
    best = max(hits, key=lambda h: (h.confidence, -h.index))
    return best.context, best.confidence


def payloads_for(context: str, *, numeric: bool = False) -> tuple[str, ...]:
    """Payload families worth sending for this context."""
    base = list(PAYLOADS_FOR_CONTEXT.get(context, PAYLOADS_FOR_CONTEXT[UNKNOWN]))
    if context in SQL_CONTEXTS and numeric:
        base.extend(("sql-quote", "sql-dquote", "sql-comment"))
    elif context in SQL_CONTEXTS:
        base.extend(("sql-quote", "ssti-math"))
    if context == URL_ATTR:
        base.append("open-redirect")
    # De-duplicate while preserving order.
    seen: set[str] = set()
    out = []
    for p in base:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return tuple(out)


def is_numeric(value: str) -> bool:
    return bool(re.fullmatch(r"\d{1,12}", (value or "").strip()))
