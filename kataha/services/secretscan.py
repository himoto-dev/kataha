"""Find credentials in published source maps, and refuse the look-alikes.

A 19.8 MB map from knowledge.cloud.coveo.com produced 75 "secret-like assignments".
Every one was a CSS class name inside monaco-editor's theme file:

    token: "variable.predefined"

The pattern matched the word "token", a colon, and a quoted string. That is a
highlighting rule, not a credential, and reporting seventy-five of them would have
been the same class of error this project keeps finding in other people's software.

So a candidate has to look like a key rather than a word that contains one: a long
opaque body, no dots-as-class-separators, and not a CSS identifier.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

# Assignment shapes that hold a credential. Deliberately anchored on a key that ends
# the name, so "token" alone does not match "token: 'variable.predefined'".
_ASSIGNMENT = re.compile(
    r"""(?:^|[^A-Za-z0-9_])(?P<key>
        (?:[A-Za-z0-9_]*[_-])?(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|
        access[_-]?key[_-]?id|private[_-]?key|auth[_-]?token|access[_-]?token|
        refresh[_-]?token|bearer[_-]?token|connection[_-]?string|password|passwd)
    )
    \s*[:=]\s*
    ["'\x60](?P<value>[^"'\x60]{8,200})["'\x60]""",
    re.I | re.X,
)

# Bodies that are shapes rather than values.
_SHAPE_ONLY = re.compile(r"^[a-z]+(?:[.-][a-z]+)+$", re.I)
_PLACEHOLDER = re.compile(
    r"^(?:your|my|example|sample|test|dummy|placeholder|changeme|xxx|todo|null|"
    r"undefined|none|false|true|<|\$\{|%)",
    re.I,
)


@dataclass
class Candidate:
    source: str
    key: str
    length: int
    prefix: str

    @property
    def is_vendor(self) -> bool:
        return "node_modules" in self.source or "/vendor/" in self.source


def _is_prose(text: str) -> bool:
    """A value with a space in it is a sentence, not a key.

    my.account.posti.fi produced four "credentials" that were translation strings:
    new_password_is_same_as_old_password: "The new password must not be the same as
    the old one", and password: "aea1" from a demo page. A credential is an opaque
    token; it does not contain a space, it does not contain letters outside ASCII,
    and it does not end in a full stop.
    """
    if " " in text or "	" in text:
        return True
    if any(ord(ch) > 127 for ch in text):
        return True
    return False


def looks_like_credential(value: str) -> bool:
    """Whether a matched value could be a credential rather than a label."""
    text = value.strip()
    if len(text) < 12:
        return False
    if _is_prose(text):
        return False
    if _PLACEHOLDER.match(text):
        return False
    # "variable.predefined" and "tag.class.name" are identifiers, not keys.
    if _SHAPE_ONLY.match(text):
        return False
    if text.count(".") >= 2 and " " not in text and len(set(text)) < len(text) * 0.75:
        return False
    # A real key is mostly opaque: mixed case or digits or base64 punctuation.
    variety = sum(
        [any(c.isdigit() for c in text), any(c.isupper() for c in text),
         any(c in "-_+/=" for c in text), len(set(text)) > 12]
    )
    return variety >= 2


def scan_map(payload: str, max_bytes: int = 60_000_000) -> list[Candidate]:
    """Credentials in a source map's embedded sources."""
    try:
        data = json.loads(payload[:max_bytes])
    except Exception:
        return []
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    found: list[Candidate] = []
    for index, source in enumerate(contents):
        if not isinstance(source, str):
            continue
        for match in _ASSIGNMENT.finditer(source):
            value = match.group("value")
            if not looks_like_credential(value):
                continue
            found.append(
                Candidate(
                    source=sources[index] if index < len(sources) else "",
                    key=match.group("key").lower(),
                    length=len(value),
                    # The prefix is enough to recognise a key, never enough to use one.
                    prefix=value[:4],
                )
            )
    return found


def summarise(candidates: list[Candidate]) -> dict:
    from collections import Counter

    by_key = Counter(c.key for c in candidates)
    return {
        "candidates": len(candidates),
        "in_vendor": sum(1 for c in candidates if c.is_vendor),
        "in_app": sum(1 for c in candidates if not c.is_vendor),
        "keys": dict(by_key.most_common(10)),
    }
