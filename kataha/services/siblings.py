"""Sibling-path analysis: the method that actually produced findings.

Every defect found in this project came from one observation: a fix touched a file
and the parallel implementation of the same operation was not touched. Static
pattern matching over 400 WordPress files produced 237 candidates and all were
noise. This does the opposite -- start from a commit someone decided mattered, and
ask a narrow question about a handful of files.

    security commit -> changed files -> guard tokens the diff added
                    -> parallel files -> does the sibling contain those tokens?
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from kataha.core.models import Severity
from kataha.util.git import Repo

_SECURITY_RX = re.compile(
    r"(CVE-\d{4}-\d+|GHSA-|security|sanitiz|escap|validate|"
    r"bound|overflow|out.of.bounds|use.after|traversal|CSRF|XSS|inject|"
    r"nonce|capabilit|privilege|unserializ|deserializ|ssrf|xxe)",
    re.I,
)

_VARIANT_PAIRS = [
    ("tcp", "ws"), ("tcp", "websocket"), ("native", "web"), ("socket", "websocket"),
    ("client", "server"), ("sync", "async"), ("v1", "v2"), ("v2", "v3"),
    ("http1", "http2"), ("http2", "http3"), ("read", "write"), ("send", "recv"),
    ("encode", "decode"), ("pack", "unpack"), ("serialize", "deserialize"),
    ("import", "export"), ("get", "set"), ("push", "pull"),
]

_GUARD_RX = re.compile(
    r"(if\s*\(|return\s+(-1|false|null|nil|NULL)|throw\s|raise\s|"
    r"\.length|sizeof|strlen|count\(|empty\(|isset\(|is_null|bounds|limit|"
    r"!==?\s*null|===?\s*null|assert)",
)

_OP_RX = re.compile(
    r"(memcpy|memmove|strcpy|malloc|calloc|realloc|read\(|write\(|recv\(|send\(|"
    r"parse|decode|encode|lookup|fetch|foreach)",
    re.I,
)


@dataclass
class SiblingCandidate:
    fixed_file: str
    sibling_file: str
    guard_tokens: list[str]
    missing_tokens: list[str]
    commit: str
    rationale: str
    pattern: str = "sibling_omission"
    severity_hint: Severity = Severity.HIGH


@dataclass
class SiblingStats:
    commits_scanned: int = 0
    security_commits: int = 0
    files_considered: int = 0
    siblings_found: int = 0
    candidates: int = 0
    notes: list[str] = field(default_factory=list)


def security_commits(repo: Repo, limit: int = 300, since: str | None = None) -> list[tuple[str, str]]:
    """Commits whose message claims a security-relevant change, newest first."""
    args = ["--format=%h|%s"]
    if since:
        args.append("--since=" + since)
    out = repo.log(*args, limit=limit)
    found: list[tuple[str, str]] = []
    for line in out:
        if "|" not in line:
            continue
        sha, subject = line.split("|", 1)
        if _SECURITY_RX.search(subject):
            found.append((sha.strip(), subject.strip()))
    return found


def guard_tokens(diff: str) -> list[str]:
    """Distinct guard-shaped tokens among the lines a commit added."""
    tokens: set[str] = set()
    for line in diff.splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        body = line[1:].strip()
        if not body or body.startswith(("*", "//", "#", "/*")):
            continue
        for m in _GUARD_RX.finditer(body):
            token = re.sub(r"\s+", " ", m.group(0)).strip()
            if len(token) >= 2:
                tokens.add(token)
    return sorted(tokens)


def parallel_files(repo: Repo, path: str) -> list[str]:
    """Files that plausibly implement the same operation as `path`."""
    parts = path.split("/")
    stem_dir = "/".join(parts[:-1])
    name = parts[-1]
    if "." not in name:
        return []
    stem, ext = name.rsplit(".", 1)
    pattern = (stem_dir + "/*") if stem_dir else "*"
    listing = subprocess.run(
        ["git", "-C", repo.path, "ls-files", pattern],
        capture_output=True, text=True, check=False,
        encoding="utf-8", errors="replace",
    ).stdout.splitlines()
    out: list[str] = []
    low_stem = stem.lower()
    for other in listing:
        if other == path or not other.endswith("." + ext):
            continue
        other_stem = other.split("/")[-1].rsplit(".", 1)[0]
        low_other = other_stem.lower()
        for a, b in _VARIANT_PAIRS:
            if a in low_stem and b in low_other and low_stem.replace(a, "") == low_other.replace(b, ""):
                out.append(other)
                break
            if b in low_stem and a in low_other and low_stem.replace(b, "") == low_other.replace(a, ""):
                out.append(other)
                break
    return sorted(set(out))


def analyse_commit(repo: Repo, sha: str) -> tuple[list[SiblingCandidate], SiblingStats]:
    """Compare one fix against its parallel implementations."""
    stats = SiblingStats(commits_scanned=1, security_commits=1)
    candidates: list[SiblingCandidate] = []
    tokens = guard_tokens(repo.diff(sha))
    if not tokens:
        stats.notes.append(sha + ": no guard-shaped tokens added, nothing to compare")
        return candidates, stats
    for changed in repo.changed_files(sha):
        stats.files_considered += 1
        siblings = parallel_files(repo, changed)
        if not siblings:
            continue
        fixed_text = _read(repo, changed)
        for sib in siblings:
            stats.siblings_found += 1
            sib_text = _read(repo, sib)
            if not sib_text or not _shares_operation(fixed_text, sib_text):
                continue
            missing = [t for t in tokens if t not in sib_text]
            if not missing:
                continue
            candidates.append(
                SiblingCandidate(
                    fixed_file=changed,
                    sibling_file=sib,
                    guard_tokens=tokens,
                    missing_tokens=missing,
                    commit=sha,
                    rationale=(
                        sha + " added " + str(len(tokens)) + " guard token(s) to " + changed
                        + "; the parallel file " + sib + " performs the same operation"
                        + " and lacks " + str(len(missing)) + " of them ("
                        + ", ".join(missing[:4]) + ")"
                    ),
                )
            )
    stats.candidates = len(candidates)
    return candidates, stats


def analyse(repo: Repo, limit: int = 200, since: str | None = None) -> tuple[list[SiblingCandidate], SiblingStats]:
    """Run the sibling comparison over recent security commits."""
    out: list[SiblingCandidate] = []
    total = SiblingStats()
    for sha, subject in security_commits(repo, limit=limit, since=since):
        cands, stats = analyse_commit(repo, sha)
        total.commits_scanned += 1
        total.security_commits += 1
        total.files_considered += stats.files_considered
        total.siblings_found += stats.siblings_found
        total.notes.extend(stats.notes)
        if cands:
            total.notes.append(sha + ": " + subject + " -> " + str(len(cands)) + " candidate(s)")
        out.extend(cands)
    total.candidates = len(out)
    return out, total


def _read(repo: Repo, path: str) -> str:
    try:
        return (Path(repo.path) / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""




# ---------------------------------------------------------------------------
# Function-level siblings
# ---------------------------------------------------------------------------

# Commits that touch tests or docs are in scope for the project but say nothing
# about a missing guard in production code. They were 4 of the 16 "security"
# commits on WordPress and only added noise.
_NON_CODE_RX = re.compile(r"^(Tests|Test|Docs|Documentation|Formatting|Build|Coding Standards|i18n|Accessibility):", re.I)


def touched_functions(repo: Repo, sha: str, path: str) -> set[str]:
    """Function names that the commit actually modified in `path`.

    The hunk header carries the enclosing declaration in most languages, so the
    "@@" lines are enough to attribute a change without re-implementing a parser.
    """
    diff = repo.diff(sha)
    names: set[str] = set()
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:].strip()
            continue
        if current != path:
            continue
        if line.startswith("@@"):
            # @@ -a,b +c,d @@ optional enclosing context
            tail = line.split("@@", 2)
            if len(tail) == 3:
                m = re.search(r"([A-Za-z_]\w*)\s*\(", tail[2])
                if m:
                    names.add(m.group(1))
    return names


def analyse_functions(repo: Repo, sha: str) -> tuple[list[SiblingCandidate], SiblingStats]:
    """Compare the functions a fix touched against their name variants."""
    from kataha.util.parsing import guards_in, function_index, language_of, name_variants

    stats = SiblingStats(commits_scanned=1, security_commits=1)
    candidates: list[SiblingCandidate] = []
    for path in repo.changed_files(sha):
        lang = language_of(path)
        if not lang:
            continue
        stats.files_considered += 1
        text = _read(repo, path)
        if not text:
            continue
        index = {f.name: f for f in function_index(text, lang)}
        touched = touched_functions(repo, sha, path) & set(index)
        if not touched:
            continue
        all_guards = guards_in("\n".join(index[n].body for n in touched), lang)
        if not all_guards:
            stats.notes.append(f"{sha}: touched functions carry no guard vocabulary")
            continue
        for name in touched:
            for variant in name_variants(name):
                sib = index.get(variant)
                if sib is None:
                    continue
                stats.siblings_found += 1
                have = guards_in(sib.body, lang)
                missing = sorted(all_guards - have)
                if not missing:
                    continue
                candidates.append(
                    SiblingCandidate(
                        fixed_file=path,
                        sibling_file=path,
                        guard_tokens=sorted(all_guards),
                        missing_tokens=missing,
                        commit=sha,
                        rationale=(
                            f"{sha}: {name}() carries {sorted(all_guards)} but its "
                            f"sibling {variant}() in the same file lacks "
                            f"{missing} -- same operation, different guard coverage"
                        ),
                        severity_hint=Severity.HIGH,
                    )
                )
    stats.candidates = len(candidates)
    return candidates, stats


def analyse_full(
    repo: Repo, limit: int = 200, since: str | None = None
) -> tuple[list[SiblingCandidate], SiblingStats]:
    """Both levels: file siblings for transports, function siblings for APIs."""
    out: list[SiblingCandidate] = []
    total = SiblingStats()
    for sha, subject in security_commits(repo, limit=limit, since=since):
        total.commits_scanned += 1
        if _NON_CODE_RX.search(subject):
            total.notes.append(f"{sha}: skipped, subject is not production code")
            continue
        total.security_commits += 1
        for fn in (analyse_commit, analyse_functions):
            cands, stats = fn(repo, sha)
            total.files_considered += stats.files_considered
            total.siblings_found += stats.siblings_found
            total.notes.extend(stats.notes)
            out.extend(cands)
        if any(c.commit == sha for c in out):
            total.notes.append(f"{sha}: {subject}")
    total.candidates = len(out)
    return out, total


def _shares_operation(a: str, b: str) -> bool:
    """Whether two files operate on the same kind of thing."""
    ops_a = set(m.group(1).lower() for m in _OP_RX.finditer(a))
    ops_b = set(m.group(1).lower() for m in _OP_RX.finditer(b))
    return bool(ops_a & ops_b)