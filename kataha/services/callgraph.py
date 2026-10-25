"""Call-graph sibling analysis: find the path that should have called the check.

This is the layer that explains the defects actually found in this project.
Mosquitto is the canonical case: the fix added a call to
packet__check_in_packet_oversize() in the TCP reader. The WebSocket reader
performs the same work -- it reads a packet off a socket -- but never calls that
function. Name variants do not connect those two; the call graph does.

The algorithm is deliberately narrow:

1. From a fix commit, take the names of functions the patch started calling.
2. Find every function that calls each of those guards.
3. For each guard, group its callers by *shared context*: functions that call the
   same set of other functions are doing the same job.
4. Any function in that context group which does not call the guard is a
   candidate.

Step 3 is the precision lever. Without it every file looks like a candidate.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from kataha.core.models import Severity
from kataha.util.git import Repo
from kataha.util.parsing import function_index, language_of

# Calls that are almost always a check rather than a business action.
_GUARDISH = re.compile(
    r"(check|verify|validate|sanitiz|esc_|escape|ensure|guard|bound|limit|"
    r"assert|require|is_valid|is_safe|clamp|truncate|oversize|too_big)",
    re.I,
)

_CALL = re.compile(r"\b([A-Za-z_][\w:]*)\s*\(")
_NOT_A_CALL = {
    "if", "for", "while", "switch", "catch", "return", "sizeof", "isset", "empty",
    "array", "function", "fn", "def", "new", "and", "or", "not", "typeof",
    "foreach", "match", "case", "echo", "print", "printf", "sprintf",
}


@dataclass
class FunctionNode:
    path: str
    name: str
    start: int
    body: str
    calls: set[str] = field(default_factory=set)


@dataclass
class CallCandidate:
    pattern: str
    guard: str
    guarded_function: str
    candidate_function: str
    path: str
    line: int
    shared_calls: list[str]
    rationale: str
    commit: str
    severity_hint: Severity = Severity.HIGH


@dataclass
class CallStats:
    files_indexed: int = 0
    functions_indexed: int = 0
    guards_found: int = 0
    context_groups: int = 0
    candidates: int = 0
    notes: list[str] = field(default_factory=list)


def calls_in(body: str) -> set[str]:
    out: set[str] = set()
    for m in _CALL.finditer(body):
        name = m.group(1).split("::")[-1]
        if name.lower() in _NOT_A_CALL:
            continue
        if len(name) < 3:
            continue
        out.add(name)
    return out


def build_index(root: str | Path, max_files: int = 3000) -> tuple[dict[str, FunctionNode], CallStats]:
    """Index every function in a tree with the names it calls."""
    base = Path(root)
    stats = CallStats()
    index: dict[str, FunctionNode] = {}
    skip = {".git", "node_modules", "vendor", "third_party", "dist", "build", ".svn"}
    count = 0
    for path in base.rglob("*"):
        if count >= max_files:
            break
        if not path.is_file():
            continue
        if any(part in skip for part in path.parts):
            continue
        lang = language_of(path.name)
        if not lang:
            continue
        try:
            if path.stat().st_size > 1_500_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        count += 1
        stats.files_indexed += 1
        rel = str(path.relative_to(base)).replace("\\", "/")
        for fn in function_index(text, lang):
            key = f"{rel}::{fn.name}"
            if key in index:
                continue
            index[key] = FunctionNode(
                path=rel,
                name=fn.name,
                start=fn.start,
                body=fn.body,
                calls=calls_in(fn.body),
            )
    stats.functions_indexed = len(index)
    return index, stats


def guard_calls_from_diff(diff: str) -> set[str]:
    """Functions the patch started calling that look like checks.

    Only added lines, and only names whose spelling says "this is a check". Being
    strict here matters: a guard name that is really a business action produces a
    context group of nonsense.
    """
    out: set[str] = set()
    for line in diff.splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        body = line[1:]
        for m in _CALL.finditer(body):
            name = m.group(1).split("::")[-1]
            if name.lower() in _NOT_A_CALL or len(name) < 3:
                continue
            if _GUARDISH.search(name):
                out.add(name)
    return out


def analyse(
    repo: Repo,
    index: dict[str, FunctionNode] | None = None,
    shas: list[str] | None = None,
    min_shared: int = 2,
) -> tuple[list[CallCandidate], CallStats]:
    """For each guard seen in the given commits, find its unguarded context peers."""
    if index is None:
        index, _ = build_index(repo.path)
    stats = CallStats(
        files_indexed=len({n.path for n in index.values()}),
        functions_indexed=len(index),
    )
    if shas is None:
        from kataha.services.siblings import security_commits

        shas = [sha for sha, _ in security_commits(repo, limit=200)]

    freq = call_frequencies(index)
    callers: dict[str, set[str]] = defaultdict(set)
    for key, node in index.items():
        for called in node.calls:
            callers[called].add(key)

    seen: set[tuple[str, str, str]] = set()
    out: list[CallCandidate] = []
    for sha in shas:
        guards = guard_calls_from_diff(repo.diff(sha))
        if not guards:
            stats.notes.append(f"{sha}: patch adds no check-shaped call")
            continue
        stats.guards_found += len(guards)
        for guard in guards:
            guardians = callers.get(guard, set())
            if not guardians:
                stats.notes.append(f"{sha}: {guard}() has no caller in the tree")
                continue
            # Context group: what the guardians have in common besides the guard.
            shared = _shared_calls(guardians, index, guard, freq)
            if not shared:
                stats.notes.append(f"{sha}: {guard}() callers share no other calls")
                continue
            stats.context_groups += 1
            for key, node in index.items():
                if key in guardians:
                    continue
                overlap = node.calls & shared
                if len(overlap) < min_shared:
                    continue
                if guard in node.calls:
                    continue
                # Test helpers share every call with the code they test, so they
                # are always candidates and never interesting.
                if _is_test_function(node):
                    continue
                dedup = (guard, node.path, node.name)
                if dedup in seen:
                    continue
                seen.add(dedup)
                out.append(
                    CallCandidate(
                        pattern="call_graph_gap",
                        guard=guard,
                        guarded_function=(index[sorted(guardians)[0]].name
                                          if guardians else ""),
                        candidate_function=node.name,
                        path=node.path,
                        line=node.start,
                        shared_calls=sorted(overlap)[:6],
                        rationale=(
                            f"{sha} added a call to {guard}() on a path that does "
                            + ", ".join(sorted(overlap)[:3])
                            + f"; {node.name}() at {node.path}:{node.start} performs the "
                            + f"same work and never calls {guard}()"
                        ),
                        commit=sha,
                    )
                )
    stats.candidates = len(out)
    return out, stats


def call_frequencies(index: dict[str, FunctionNode]) -> dict[str, int]:
    """How many functions call each name.

    Needed because "shares a call" is worthless without it: in WordPress,
    apply_filters and is_wp_error appear in thousands of functions, so treating
    them as shared context made 1,098 of 13,580 functions look like siblings of
    the guarded one. A call is evidence of shared purpose only when it is rare.
    """
    freq: dict[str, int] = defaultdict(int)
    for node in index.values():
        for called in node.calls:
            freq[called] += 1
    return freq


_TEST_FN = re.compile(r"^(test_|assert|setUp|tearDown|wpSetUp|wpTearDown)", re.I)


def _is_test_function(node: "FunctionNode") -> bool:
    if _TEST_FN.search(node.name):
        return True
    low = node.path.lower()
    return "/tests/" in low or low.startswith("tests/") or "/test/" in low


def _is_ubiquitous(name: str, freq: dict[str, int], total: int, share: float = 0.005) -> bool:
    """Whether a call is too common to say anything about purpose."""
    if total <= 0:
        return False
    return freq.get(name, 0) >= max(5, int(total * share))


def _shared_calls(
    guardians: set[str],
    index: dict[str, FunctionNode],
    guard: str,
    freq: dict[str, int] | None = None,
) -> set[str]:
    """Calls the guardians have in common, excluding the guard itself.

    Common calls are the signature of a shared job. Two functions that both read a
    socket, allocate a packet and hand it to a parser are the same operation even
    if one is called tcp_read and the other ws_read.
    """
    counts: dict[str, int] = defaultdict(int)
    for key in guardians:
        node = index.get(key)
        if node is None:
            continue
        for called in node.calls:
            if called != guard:
                counts[called] += 1
    # A single guardian is the normal case -- one reader got the fix. Requiring a
    # call to appear in two guardians made the analysis produce nothing at all for
    # exactly the shape it exists to find. Half the guardians rounded up, minimum
    # one, keeps a lone guardian usable without letting a crowd of loosely related
    # callers drown the signal.
    threshold = max(1, (len(guardians) + 1) // 2)
    common = {name for name, n in counts.items() if n >= threshold}
    if freq is None:
        freq = call_frequencies(index)
    total = len(index)
    # Drop the calls that every file makes. What remains is the signature of a
    # specific job rather than of the framework.
    return {name for name in common if not _is_ubiquitous(name, freq, total)}