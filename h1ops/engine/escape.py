"""Context-aware escape analysis.

A reflection only matters when the character that would break out of the current
syntactic context survives unescaped. "The payload came back" is not evidence;
"the quote came back raw while the angle bracket was encoded" is.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .context import (
    HTML_ATTR_BARE,
    HTML_ATTR_DQ,
    HTML_ATTR_SQ,
    HTML_COMMENT,
    HTML_TEXT,
    SCRIPT_BLOCK,
    SCRIPT_STRING_DQ,
    SCRIPT_STRING_SQ,
    URL_ATTR,
    locate,
)

# The character that must survive for the context to be escapable.
BREAKOUT_CHAR = {
    HTML_ATTR_DQ: '"',
    HTML_ATTR_SQ: "'",
    HTML_ATTR_BARE: " ",
    HTML_TEXT: "<",
    SCRIPT_BLOCK: "<",
    SCRIPT_STRING_DQ: '"',
    SCRIPT_STRING_SQ: "'",
    URL_ATTR: "",
    HTML_COMMENT: ">",
}

# How each engine encodes the breakout character.
ENCODINGS = {
    '"': ('"', "&quot;", "&#34;", "&#x22;", "\\x22", "\\u0022", "%22"),
    "'": ("'", "&#39;", "&#x27;", "&apos;", "\\x27", "\\u0027", "%27"),
    "<": ("<", "&lt;", "&#60;", "&#x3c;", "\\x3c", "\\u003c", "%3c"),
    ">": (">", "&gt;", "&#62;", "&#x3e", "\\x3e", "\\u003e", "%3e"),
    " ": (" ", "&nbsp;", "&#32;", "%20"),
}


@dataclass
class EscapeVerdict:
    context: str = ""
    breakout: str = ""
    raw: bool = False
    encoded: bool = False
    verdict: str = "no-reflection"
    confidence: float = 0.0
    evidence: str = ""

    def as_dict(self) -> dict:
        return {"context": self.context, "breakout": self.breakout,
                "raw": self.raw, "encoded": self.encoded,
                "verdict": self.verdict, "confidence": self.confidence,
                "evidence": self.evidence[:400]}



def _encode_all(payload: str, forms: dict) -> list[str]:
    """Every way the payload could come back with characters encoded."""
    """Every way the payload could come back with characters encoded."""
    out = []
    chars = list(payload)
    for target, repl in forms.items():
        if target in payload:
            out.append(payload.replace(target, repl))
    # All-metacharacters-encoded variant.
    full = payload
    for target, repl in forms.items():
        full = full.replace(target, repl)
    if full != payload:
        out.append(full)
    return out


def _locate_encoded(body: str, payload: str):
    """Find the payload when some or all of its metacharacters are encoded."""
    from .context import ContextHit, _context_at

    forms = {'"': "&quot;", "'": "&#39;", "<": "&lt;", ">": "&gt;",
             "\\x22": "\\u0022", "\\x27": "\\u0027"}
    candidates = _encode_all(payload, forms)
    # A JavaScript string context escapes with a backslash, not an HTML entity.
    candidates.append(payload.replace('"', '\\"').replace("'", "\\'"))
    candidates.append(payload.replace('"', '\\x22').replace("'", '\\x27'))
    for variant in candidates:
        idx = body.find(variant)
        if idx >= 0:
            ctx, conf = _context_at(body, idx)
            return [ContextHit(ctx, idx, body[max(0, idx - 160): idx + 220], conf)]
    return []

def analyse(body: str, payload: str, *, context: str = "") -> EscapeVerdict:
    """Decide whether the payload escaped its context.

    Returns "escaped" (safe), "breakout" (context escapable) or
    "no-reflection" (payload absent or only self-referenced).
    """
    v = EscapeVerdict(context=context)
    if not payload:
        return v

    # The payload may come back verbatim, or with any of its metacharacters
    # encoded. Searching only for the literal string misses the encoded case
    # entirely and reports "no reflection" where the app actually echoed safely.
    hits = locate(body, payload)
    if not hits:
        hits = _locate_encoded(body, payload)
    if not hits:
        return v

    # Use the context observed at the reflection, not the one guessed earlier.
    hit = hits[0]
    v.context = context or hit.context
    v.evidence = hit.window
    v.breakout = BREAKOUT_CHAR.get(v.context, "")

    if not v.breakout:
        # Nothing to break out of in this context.
        v.verdict = "not-escapable"
        v.confidence = 0.0
        return v

    window = hit.window.lower()
    variants = ENCODINGS.get(v.breakout, (v.breakout,))
    raw_form = variants[0]
    encoded_forms = variants[1:]

    # Decide raw vs encoded by asking whether the *whole payload* survived
    # literally. A single-character search inside the window matches the
    # surrounding markup (the closing quote of the attribute itself), which made
    # correctly-escaped output look like a breakout.
    lowered = payload.lower()
    v.raw = lowered in window
    v.encoded = any(e in window for e in encoded_forms)

    if not v.raw and v.encoded:
        # Only the encoded form is present: the application escaped it.
        v.verdict = "escaped"
        v.confidence = 0.0
        return v

    if v.raw and not v.encoded:
        v.verdict = "breakout"
        v.confidence = 0.85
    elif v.raw and v.encoded:
        # Mixed: the value appears twice with different handling. Still worth a
        # look but not conclusive on its own.
        v.verdict = "mixed"
        v.confidence = 0.5
    elif v.encoded:
        v.verdict = "escaped"
        v.confidence = 0.0
    else:
        v.verdict = "inconclusive"
        v.confidence = 0.2
    return v


def as_signal(verdict: EscapeVerdict):
    """Convert a breakout verdict into the existing Signal type."""
    from .signals import Signal

    if verdict.verdict != "breakout":
        return None
    return Signal("reflection-breakout", verdict.confidence,
                  "%s breakout: %r survives unescaped"
                  % (verdict.context, verdict.breakout),
                  verdict.evidence)
