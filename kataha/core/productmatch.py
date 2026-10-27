"""Match an advisory's product list against a programme name, by word.

The first version of this check was `name in products.lower()`. Against 3,820
advisories it produced 23 matches, of which 22 were wrong:

    'post'        matched Postgres, postal-mime, ApostropheCMS, postgresql,
                  Jenkins Global Post Script Plugin, /postfile/upload
    'pine'        matched Alpine, Pine 4.x (a 1990s mail client), c-client
    'blockchain'  matched nimiq-blockchain and a malicious rubygem

Only 'tencent' -> github.com/Tencent/WeKnora was real. That is lesson 5 again,
in a third instrument, so the matcher is now a function with tests.
"""

from __future__ import annotations

import re

#: Names short enough to be ambiguous in prose. These require an exact word.
_MIN_LEN = 5

def _word(name: str) -> re.Pattern[str]:
    # A hyphen continues an identifier, so 'nimiq-blockchain' does not name
    # blockchain.com. A dot separates one, so 'com.infomaniak.drive' does
    # name Infomaniak.
    return re.compile(r"(?<![a-z0-9-])" + re.escape(name) + r"(?![a-z0-9-])")

def matches_programme(products: str, name: str) -> bool:
    """Whether the product list names this programme as a standalone word.

    'post' no longer matches 'Postgres', because 'post' is followed by 'g'.
    'tencent' still matches 'github.com/Tencent/WeKnora', because the path
    separator is not a letter or digit.
    """
    if not products or not name:
        return False
    n = name.lower().strip()
    if len(n) < _MIN_LEN:
        return False
    return bool(_word(n).search(products.lower()))
