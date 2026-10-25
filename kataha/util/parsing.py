"""Light-weight source parsing: functions, name variants, guard vocabulary.

Not a parser. It extracts function boundaries well enough to answer one question:
"does the parallel implementation of this operation perform the same check?"
A real AST would be more accurate and would also make the tool language-specific;
this stays good enough across PHP, JS, Java, C and Python with one code path.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class FunctionSpan:
    name: str
    start: int          # 1-based line of the definition
    end: int            # 1-based line of the last brace, or start if unknown
    body: str


_DEFS = {
    "php": [re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(", re.I)],
    "js": [
        re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\("),
        re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\()"),
        re.compile(r"^\s*(?:static\s+|async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{", re.M),
    ],
    "java": [re.compile(r"\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?\{")],
    "c": [re.compile(r"^[A-Za-z_][\w\s\*]*\b([A-Za-z_]\w*)\s*\([^;]*\)\s*\{", re.M)],
    "py": [re.compile(r"^\s*def\s+([A-Za-z_]\w*)\s*\(", re.M)],
}

_EXT_LANG = {
    ".php": "php", ".js": "js", ".mjs": "js", ".ts": "js", ".jsx": "js",
    ".java": "java", ".kt": "java",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c",
    ".py": "py",
}


def language_of(path: str) -> str | None:
    if "." not in path:
        return None
    return _EXT_LANG.get("." + path.rsplit(".", 1)[1].lower())


def function_index(text: str, lang: str) -> list[FunctionSpan]:
    """Locate function definitions and their approximate extents."""
    defs = _DEFS.get(lang)
    if not defs:
        return []
    lines = text.splitlines()
    starts: list[tuple[str, int]] = []
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith(("*", "//", "#", "/*", "* ")):
            continue
        for rx in defs:
            m = rx.search(line)
            if m:
                name = m.group(1)
                if name in ("if", "for", "while", "switch", "catch", "return", "function"):
                    continue
                starts.append((name, i))
                break
    spans: list[FunctionSpan] = []
    for idx, (name, start) in enumerate(starts):
        end = starts[idx + 1][1] - 1 if idx + 1 < len(starts) else len(lines)
        body = "\n".join(lines[start - 1 : end])
        spans.append(FunctionSpan(name=name, start=start, end=end, body=body))
    return spans


# Verb pairs that name the same operation in two directions. Sibling search uses
# these so wp_insert_post finds wp_update_post, not an unrelated neighbour.
VERB_PAIRS = [
    ("get", "set"), ("insert", "update"), ("insert", "delete"), ("update", "delete"),
    ("add", "remove"), ("create", "delete"), ("read", "write"), ("send", "recv"),
    ("encode", "decode"), ("pack", "unpack"), ("serialize", "deserialize"),
    ("import", "export"), ("push", "pull"), ("open", "close"), ("start", "stop"),
    ("tcp", "ws"), ("native", "web"), ("sync", "async"), ("client", "server"),
]

# Suffixes that mark a near-variant of the same operation.
VARIANT_SUFFIXES = [
    "_field", "_fields", "_meta", "_raw", "_safe", "_unsafe", "_internal",
    "_list", "_many", "_all", "_single", "_item", "_cb", "_impl", "_ex",
]


def name_variants(name: str) -> set[str]:
    """Names that plausibly implement the same operation as `name`.

    Two mechanisms, both conservative: swap one verb for its pair, and add or strip
    one known suffix. Anything looser produces siblings nobody can act on.
    """
    low = name.lower()
    out: set[str] = set()
    for a, b in VERB_PAIRS:
        for x, y in ((a, b), (b, a)):
            if low.startswith(x):
                out.add(y + name[len(x):])
            if low.endswith(x):
                out.add(name[: -len(x)] + y)
            if x in low:
                out.add(name[: low.index(x)] + y + name[low.index(x) + len(x):])
    for suffix in VARIANT_SUFFIXES:
        if low.endswith(suffix):
            out.add(name[: -len(suffix)])
        else:
            out.add(name + suffix)
    out.discard(name)
    return {v for v in out if v and len(v) >= 3}


# What counts as a check, per language family. The C list is about sizes; the PHP
# list is about the sanitisers WordPress actually uses, which the first version of
# this analysis did not recognise at all.
GUARDS = {
    "php": [
        "sanitize_", "esc_", "absint", "intval", "floatval", "wp_unslash",
        "is_wp_error", "isset", "empty(", "wp_verify_nonce", "current_user_can",
        "check_ajax_referer", "(int)", "(string)", "wp_kses", "validate_",
        "in_array", "array_key_exists", "strlen", "mb_strlen", "preg_match",
    ],
    "js": [
        "typeof", "Number.isInteger", "parseInt", "parseFloat", "isNaN",
        "encodeURIComponent", "validate", "sanitize", "escape", "instanceof",
        "Array.isArray", ".length", "=== null", "== null",
    ],
    "java": [
        "requireNonNull", "instanceof", "isEmpty", "isBlank", "Objects.",
        ".length", ".size(", "throw new", "IllegalArgument", "null)",
    ],
    "c": [
        "if (", "if(", "sizeof", "strlen", "MAX", "MIN", "return -1",
        "bounds", "assert", "> ", "< ", "!= NULL", "== NULL",
    ],
    "py": [
        "is None", "is not None", "if not ", "len(", "raise ", "assert ",
        "isinstance(", "try:",
    ],
}


def guards_in(text: str, lang: str) -> set[str]:
    """Which guard vocabulary appears in a snippet."""
    vocab = GUARDS.get(lang, [])
    return {g for g in vocab if g in text}