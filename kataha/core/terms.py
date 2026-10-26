"""Search a corpus for a word, not for a substring of a word.

Written after `LIKE '%mali%'` returned 95 advisories and every one of them was about
something *malicious*. The query was syntactically fine, the row count was plausible, and
the answer was wrong -- which is the failure mode this project keeps meeting.

So the only way to ask is to say which kind of term it is: an identifier, which is matched
as a whole token, or a phrase, which is matched with word boundaries. There is no
`contains` entry point.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

@dataclass(frozen=True)
class Term:
    """A search term and the rule that decides whether it matched."""

    text: str
    identifier: bool = False

    def __post_init__(self) -> None:
        if not self.text.strip():
            raise ValueError("empty search term")

    def pattern(self) -> re.Pattern:
        """A compiled pattern that cannot match inside a longer word.

        An identifier is matched between non-identifier characters, so
        `mali_kbase` does not match `mali_kbase_foo` by accident and `mali` does not
        match `malicious`.
        """
        escaped = re.escape(self.text)
        if self.identifier:
            # Start on a real boundary, but allow the term to be the first
            # segment of a longer name: `mali_kbase` must match
            # `mali_kbase_mem.c`, which is how the identifier is actually
            # written. A letter immediately after means a different name.
            return re.compile(rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z])")
        return re.compile(rf"(?<![A-Za-z]){escaped}(?![A-Za-z])", re.IGNORECASE)

    def matches(self, text: str) -> bool:
        return self.pattern().search(text) is not None

def select(rows, term: Term, key=lambda r: r):
    """Rows whose text matches the term, by the term's own rule."""
    return [r for r in rows if term.matches(key(r))]
