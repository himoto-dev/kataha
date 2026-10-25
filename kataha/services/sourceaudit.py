"""Static checks over a source tree.

This is deliberately not a fuzzer and not a taint tracker. It answers one narrow
question per check -- "does this file contain the shape that the pattern says is
dangerous, in a place where the guard is missing?" -- and emits candidates with a
file:line and the reason. Every candidate is meant to be read by a person next.

The three checks here are the ones that earned their place in this project:
they describe defects that were actually found, so they start from a real shape
rather than a generic rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from kataha.core.models import Severity


@dataclass
class SourceCandidate:
    pattern: str
    path: str
    line: int
    snippet: str
    rationale: str
    severity_hint: Severity = Severity.MEDIUM


@dataclass
class AuditStats:
    files_scanned: int = 0
    skipped_large: int = 0
    candidates: int = 0
    by_pattern: dict[str, int] = field(default_factory=dict)


# Language sets matter: a PHP title is not a C memcpy, and running every check on
# every file wastes a round on noise.
_PHP = {".php"}
_C = {".c", ".h"}
_JAVA = {".java", ".kt"}
_JS = {".js", ".ts", ".mjs"}

_MAX_BYTES = 1_500_000

# --- checks -----------------------------------------------------------------

# boundary_missing: an explicit length arithmetic feeding an allocation or copy,
# where the operands are not obviously bounded. Deliberately narrow: strcpy with a
# literal is fine, strcpy with a sum of lengths deserves a look.
_C_COPY = re.compile(
    r"\b(memcpy|memmove|strncpy|strcpy|sprintf|snprintf|alloca|malloc|calloc)\s*\(",
)
_C_ARITH = re.compile(r"[+*]\s*\w*(len|size|count|n)\w*|\w*(len|size|count)\w*\s*[+*]")

# null_unchecked: a lookup whose result can be absent, dereferenced on the next
# statement without an intervening check. PHP and Java both make this cheap to see.
# A lookup is a *call* whose name begins with a verb. Attribute access must not
# match: the first version allowed an optional "->" and listed "first", so
# $user->first_name looked like a lookup and every WordPress file produced
# candidates. Precision is the only thing that makes a check worth running.
# The verb list lives in _ASSIGN_CALL below, where the assigned variable is
# captured as well. Attribute access must never match: the first version allowed
# an optional "->" and listed "first", so $user->first_name looked like a lookup
# and every WordPress file produced a candidate. Precision is the only thing that
# makes a check worth running.

# authz_gap: a handler that performs a state-changing call while a sibling handler
# in the same file performs a capability check. The pair is the signal.
_CAP_CHECK = re.compile(
    r"(current_user_can|check_ajax_referer|wp_verify_nonce|is_user_logged_in|"
    r"check_permission|has_permission|require_role|authorize)",
    re.I,
)
_STATE_CHANGE = re.compile(
    r"(update_option|delete_option|wp_insert_post|wp_update_post|wp_delete_post|"
    r"update_user_meta|delete_user_meta|\$_POST|\$_REQUEST|set_option|save\()",
    re.I,
)


def audit(root: str | Path, max_files: int = 4000) -> tuple[list[SourceCandidate], AuditStats]:
    """Run every check over a tree and return candidates plus coverage stats."""
    base = Path(root)
    stats = AuditStats()
    out: list[SourceCandidate] = []
    if not base.exists():
        return out, stats

    # Absolute path is kept alongside the display path: re-reading a tree by its
    # relative name resolves against the process CWD, not the tree root, which
    # silently produced zero authz candidates the first time this ran.
    php_handlers: dict[str, tuple[Path, list[tuple[int, str]]]] = {}
    for path in _walk(base, stats, max_files):
        suffix = path.suffix.lower()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stats.files_scanned += 1
        rel = str(path.relative_to(base)).replace("\\", "/")

        if suffix in _C:
            out.extend(_check_boundary(rel, text))
        if suffix in _PHP or suffix in _JAVA or suffix in _JS:
            out.extend(_check_null(rel, text, suffix))
        if suffix in _PHP:
            php_handlers[rel] = (
                path,
                [
                    (i, line)
                    for i, line in enumerate(text.splitlines(), 1)
                    if _STATE_CHANGE.search(line)
                ],
            )

    out.extend(_check_authz(php_handlers))

    stats.candidates = len(out)
    for c in out:
        stats.by_pattern[c.pattern] = stats.by_pattern.get(c.pattern, 0) + 1
    return out, stats


def _walk(base: Path, stats: AuditStats, max_files: int):
    """Yield candidate files, skipping vendor trees and very large files."""
    skip = {".git", "node_modules", "vendor", "third_party", "dist", "build", ".svn"}
    count = 0
    for path in base.rglob("*"):
        if count >= max_files:
            return
        if not path.is_file():
            continue
        if any(part in skip for part in path.parts):
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                stats.skipped_large += 1
                continue
        except OSError:
            continue
        count += 1
        yield path


def _check_boundary(rel: str, text: str) -> list[SourceCandidate]:
    out: list[SourceCandidate] = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if line.lstrip().startswith(("*", "//", "/*")):
            continue
        if not _C_COPY.search(line):
            continue
        if not _C_ARITH.search(line):
            continue
        out.append(
            SourceCandidate(
                pattern="boundary_missing",
                path=rel,
                line=i,
                snippet=line.strip()[:160],
                rationale=(
                    "copy/allocation whose length is an arithmetic expression; "
                    "confirm the operands are bounded before the call"
                ),
                severity_hint=Severity.HIGH,
            )
        )
    return out


_ASSIGN_CALL = re.compile(
    r"^\s*\$(?P<var>\w+)\s*=\s*"
    r"(?:[\w\\]+::|\$\w+->)?"
    r"(?:get|find|fetch|load|lookup|search|match|single)\w*\s*\(",
    re.I,
)
_ASSIGN_MAYBE = re.compile(r"^\s*\$(\w+)\s*=\s*[^=]", re.I)


def _check_null(rel: str, text: str, suffix: str) -> list[SourceCandidate]:
    """Flag a lookup result dereferenced before any presence check.

    This is a small variable-flow analysis rather than a line-adjacency rule.
    The adjacency version produced 1,348 candidates on 400 WordPress files, all
    false: PHP attribute access such as $user->first_name looked like a lookup
    because "first" was in the verb list. Here we track the assigned variable and
    only follow that name, and only for calls whose name starts with a real verb.
    """
    out: list[SourceCandidate] = []
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith(("*", "//", "/*", "#")):
            continue
        m = _ASSIGN_CALL.match(line)
        if not m:
            continue
        var = m.group("var")
        deref = re.compile(r"\$" + re.escape(var) + r"\s*(?:->|\[)", re.I)
        guard = re.compile(
            r"(?:if\s*\(|!\s*|is_null\s*\(|isset\s*\(|empty\s*\(|"
            r"===?\s*null|!==?\s*null|\?\?)[^;]*\$" + re.escape(var) + r"\b",
            re.I,
        )
        # Scan forward until the variable is dereferenced or falls out of scope.
        for j in range(i + 1, min(i + 12, len(lines))):
            nxt = lines[j]
            if guard.search(nxt):
                break
            if re.match(r"\s*\}", nxt):
                break
            # A reassignment only ends the search if it rebinds the *same*
            # variable. Testing mere presence of "$var" in the line made
            # "$name = $user->display_name" look like a rebind of $user, which
            # silently suppressed every real hit.
            other = _ASSIGN_MAYBE.match(nxt)
            if other and other.group(1) == var:
                break
            if deref.search(nxt):
                out.append(
                    SourceCandidate(
                        pattern="null_unchecked",
                        path=rel,
                        line=j + 1,
                        snippet=nxt.strip()[:160],
                        rationale=(
                            f"${var} comes from a lookup on line {i + 1} and is "
                            f"dereferenced here with no presence check"
                        ),
                        severity_hint=Severity.MEDIUM,
                    )
                )
                break
    return out


def _check_authz(
    php_handlers: dict[str, tuple[Path, list[tuple[int, str]]]],
) -> list[SourceCandidate]:
    """Flag files that change state in some handlers and check capability in none."""
    out: list[SourceCandidate] = []
    for rel, (abs_path, entries) in php_handlers.items():
        if not entries:
            continue
        try:
            text = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _CAP_CHECK.search(text):
            continue
        line_no, line = entries[0]
        out.append(
            SourceCandidate(
                pattern="authz_gap",
                path=rel,
                line=line_no,
                snippet=line.strip()[:160],
                rationale=(
                    f"{len(entries)} state-changing call(s) in this file and no "
                    "capability or nonce check anywhere in it"
                ),
                severity_hint=Severity.HIGH,
            )
        )
    return out
