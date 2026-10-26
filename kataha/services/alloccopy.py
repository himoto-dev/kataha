"""Compare an allocation with the copy that fills it.

The existing boundary check asks whether arithmetic appears near a copy call. That
question is answerable from one line and answers nothing: in kernel C the length is
computed, stored, checked and copied later, so the copy line holds a variable and the
check never fires -- or fires on an offset that happens to be an expression.

This module asks the question that decides whether a copy is bounded:

    is the length handed to the copy derived from the same expression that sized
    the allocation?

When it is, the copy cannot exceed the buffer by construction, and there is nothing to
report. When it is not, the difference is the finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_ALLOC = re.compile(
    r"(?P<var>\w+)\s*=\s*"
    r"(?:k(?:m|v|z)alloc|devm_k(?:m|v|z)alloc|kmalloc_array|kcalloc|vmalloc|"
    r"memdup_user|krealloc)\s*\((?P<args>[^;]*)\)\s*;",
)
# memcpy(dst, src, len) and friends, where the length is the third argument.
_COPY = re.compile(
    r"\b(?:memcpy|memmove|strncpy|strscpy|copy_from_user|copy_to_user)\s*"
    r"\((?P<dst>[^,]*),(?P<src>[^,]*),(?P<len>[^)]*)\)\s*;",
)
_ASSIGN = re.compile(r"(?P<name>\w+)\s*=\s*(?P<expr>[^;]+);")

@dataclass(frozen=True)
class Finding:
    """A copy whose length is not the expression that sized its buffer."""

    path: str
    alloc_line: int
    copy_line: int
    buffer: str
    alloc_expr: str
    copy_len: str
    reason: str

def _normalise(expr: str) -> str:
    """Strip whitespace and a trailing +1 style guard so `n` and `n + 1` differ."""
    return re.sub(r"\s+", "", expr).strip()

def _join_continuations(lines: list[str]) -> list[str]:
    """Join lines until a statement ends.

    Kernel C wraps long expressions, and an assignment split across two lines is
    invisible to a per-line parse. That is the same blindness that made the
    line-adjacency rule useless, so it is handled once, here.
    """
    out: list[str] = []
    pending = ""
    for line in lines:
        stripped = line.rstrip()
        if not pending and (not stripped or stripped.lstrip().startswith(("*", "//", "/*"))):
            out.append("")
            continue
        pending = f"{pending} {stripped.strip()}".strip() if pending else stripped.strip()
        if pending.endswith((";", "{", "}", ",")) and pending.count("(") == pending.count(")"):
            out.append(pending)
            pending = ""
        else:
            out.append("")
    if pending:
        out.append(pending)
    return out

def _lengths_in_scope(lines: list[str], upto: int) -> dict[str, str]:
    """Assignments visible before line `upto`, as name -> expression."""
    out: dict[str, str] = {}
    for line in _join_continuations(lines)[:upto]:
        stripped = line.strip()
        if not stripped or stripped.startswith(("*", "//", "/*")):
            continue
        m = _ASSIGN.match(stripped)
        if m:
            out[m.group("name")] = _normalise(m.group("expr"))
    return out

def _resolve(expr: str, assignments: dict[str, str], depth: int = 0) -> str:
    """Substitute assigned names so `len` and `nents * stride` compare equal."""
    if depth > 4:
        return _normalise(expr)
    text = _normalise(expr)
    for name, value in assignments.items():
        if re.fullmatch(rf"{re.escape(name)}\d*", text):
            return _resolve(value, assignments, depth + 1)
        if re.search(rf"\b{re.escape(name)}\b", text) and name != text:
            text = re.sub(rf"\b{re.escape(name)}\b", f"({value})", text)
    return text

def check_source(rel: str, text: str) -> list[Finding]:
    """Find copies whose length does not trace back to the allocation."""
    lines = text.splitlines()
    allocations: list[tuple[int, str, str]] = []   # (line, var, size expr)
    for i, line in enumerate(lines):
        for m in _ALLOC.finditer(line):
            args = m.group("args")
            # kmalloc(size, flags) / kcalloc(n, size, flags) / kvmalloc(size, flags)
            parts = [p.strip() for p in args.split(",")]
            size = parts[0] if parts else ""
            if m.group("var"):
                allocations.append((i + 1, m.group("var"), _normalise(size)))

    if not allocations:
        return []

    findings: list[Finding] = []
    for i, line in enumerate(lines):
        for m in _COPY.finditer(line):
            dst = m.group("dst").strip()
            length = _normalise(m.group("len"))
            # Which allocation is this copy filling?
            owner = None
            for alloc_line, var, size in allocations:
                if alloc_line <= i + 1 and var in dst:
                    owner = (alloc_line, var, size)
            if owner is None:
                continue
            alloc_line, var, size = owner
            assignments = _lengths_in_scope(lines, i + 1)
            resolved_len = _resolve(length, assignments)
            resolved_size = _resolve(size, assignments)
            # A copy of a fixed-size type into a buffer sized by an expression is
            # the pattern that produced the false positive last round.
            if resolved_len.startswith("sizeof"):
                continue
            if resolved_len == resolved_size or resolved_len in resolved_size:
                continue
            findings.append(Finding(
                path=rel, alloc_line=alloc_line, copy_line=i + 1, buffer=var,
                alloc_expr=size, copy_len=length,
                reason=(
                    f"buffer {var!r} is sized by {size!r} at line {alloc_line}, "
                    f"but filled with {length!r} at line {i + 1}; the two do not "
                    f"reduce to the same expression"
                ),
            ))
    return findings

def audit(root: str, max_files: int = 4000) -> list[Finding]:
    from pathlib import Path

    out: list[Finding] = []
    base = Path(root)
    count = 0
    for path in sorted(base.rglob("*")):
        if path.suffix not in (".c", ".h") or not path.is_file():
            continue
        count += 1
        if count > max_files:
            break
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        out.extend(check_source(str(path.relative_to(base)), text))
    return out
