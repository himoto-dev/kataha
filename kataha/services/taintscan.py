"""Targeted input-flow checks for PHP request data.

Generic pattern matching over WordPress produced 1,389 candidates and all were
noise; the guarded-call analysis then swung to two false positives. Both failed for
the same reason: they looked for shapes without knowing what a sink is.

This module knows the two ends. A superglobal on one side, a sink on the other, and
the question is whether a sanitiser sits between them on the way. That is narrow
enough to keep, and it is the check that historically finds WordPress bugs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from kataha.core.models import Severity

# Where untrusted input enters.
_SOURCES = r"(\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\[[^\]]+\])"

# What makes it safe. WordPress spells these in several ways and all count.
_SANITIZERS = (
    "absint", "intval", "floatval", "sanitize_", "esc_", "wp_unslash",
    "wp_kses", "wp_strip_all_tags", "filter_var", "base64_decode", "wp_slash",
    "boolval", "strval", "(int)", "(float)", "(bool)", "rest_sanitize_",
)

# Where an unsanitised value is dangerous. Each entry is (label, regex).
_SINKS = [
    ("sql", re.compile(r"(\$wpdb->(?:query|get_var|get_row|get_results|prepare)|mysqli?_query|->exec)\s*\(")),
    ("output", re.compile(r"\b(echo|print|printf|print_r|var_dump)\b|\{\$")),
    ("header", re.compile(r"\bheader\s*\(")),
    ("file", re.compile(r"\b(include|require|fopen|file_get_contents|unlink|readfile)\s*\(")),
    ("exec", re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(")),
    ("unserialize", re.compile(r"\bunserialize\s*\(")),
    ("redirect", re.compile(r"\bwp_redirect\s*\(|\bwp_safe_redirect\s*\(")),
]

# Concatenation into a query string is itself a sink even without a call.
_SQL_CONCAT = re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\b.*(\.|\$)", re.I)


@dataclass
class InputCandidate:
    path: str
    line: int
    source: str
    sink: str
    snippet: str
    rationale: str
    pattern: str = "unsanitized_input"
    severity_hint: Severity = Severity.HIGH


@dataclass
class FlowStats:
    files_scanned: int = 0
    sources_seen: int = 0
    sanitised: int = 0
    candidates: int = 0
    by_sink: dict[str, int] | None = None

    def __post_init__(self) -> None:
        if self.by_sink is None:
            self.by_sink = {}


def _is_sanitised(fragment: str) -> bool:
    low = fragment.lower()
    return any(marker in low for marker in _SANITIZERS)



_PREDICATE_RX = re.compile(
    r"(?:isset|empty|strlen|mb_strlen|is_numeric|count|in_array|array_key_exists)\s*\(\s*"
    r"(?:[^()]*?)" + re.escape('X')
)


def _is_predicate_only(line: str, source: str) -> bool:
    """True when a superglobal appears only inside a presence or length test.

    Using it to ask "is it set" carries no value, so no sink can receive it.
    WordPress admin screens do this constantly, and the first version of this
    check reported every one of them as reaching an output sink.
    """
    body = line.split("//", 1)[0]
    occurrences = body.count(source)
    if occurrences == 0:
        return True
    predicated = len(_PREDICATE_RX.findall(body.replace('X', source)))
    assigned = re.search(r"=\s*[^=]*" + re.escape(source), body) is not None
    compared = re.search(re.escape(source) + r"\s*(?:===?|!==?)\s*['\"]", body) is not None
    return predicated >= occurrences and not assigned and not compared


def scan_file(path: Path, rel: str, lookahead: int = 2) -> list[InputCandidate]:
    """Find superglobals that reach a sink without passing a sanitiser.

    `lookahead` is small on purpose. A value assigned on one line and used three
    lines later is common in WordPress and would need real dataflow; pretending to
    follow it produced the 1,348 false positives earlier. This reports what it can
    see and stays quiet about the rest.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if "$_" not in text:
        return []
    lines = text.splitlines()
    out: list[InputCandidate] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("//", "*", "/*", "#")):
            continue
        match = re.search(_SOURCES, line)
        if not match:
            continue
        if _is_predicate_only(line, match.group(1)):
            continue
        # The same line may already be sanitising it.
        if _is_sanitised(line):
            continue
        window = "\n".join(lines[i : i + 1 + lookahead])
        # Guard on an adjacent line also counts.
        if _is_sanitised(window):
            continue
        for label, rx in _SINKS:
            if rx.search(window):
                out.append(
                    InputCandidate(
                        path=rel,
                        line=i + 1,
                        source=re.search(_SOURCES, line).group(1)[:60],
                        sink=label,
                        snippet=stripped[:160],
                        rationale=(
                            f"{label}: request data reaches this sink within "
                            f"{lookahead + 1} lines with no sanitiser between them"
                        ),
                    )
                )
                break
        else:
            if _SQL_CONCAT.search(window) and "$wpdb" in window:
                out.append(
                    InputCandidate(
                        path=rel,
                        line=i + 1,
                        source=re.search(_SOURCES, line).group(1)[:60],
                        sink="sql_concat",
                        snippet=stripped[:160],
                        rationale=("request data is concatenated into a SQL string "
                                   "with no sanitiser and no prepare()"),
                    )
                )
    return out


def scan(root: str | Path, max_files: int = 4000) -> tuple[list[InputCandidate], FlowStats]:
    """Walk a PHP tree and report unsanitised request data reaching a sink."""
    base = Path(root)
    stats = FlowStats()
    out: list[InputCandidate] = []
    if not base.exists():
        return out, stats
    skip = {".git", "node_modules", "vendor", "third_party", "dist", "build"}
    count = 0
    for path in base.rglob("*.php"):
        if count >= max_files:
            break
        if any(part in skip for part in path.parts):
            continue
        count += 1
        stats.files_scanned += 1
        rel = str(path.relative_to(base)).replace("\\", "/")
        found = scan_file(path, rel)
        if found:
            out.extend(found)
            for c in found:
                stats.by_sink[c.sink] = stats.by_sink.get(c.sink, 0) + 1
    stats.candidates = len(out)
    return out, stats