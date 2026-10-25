"""Sibling analysis: the narrow question, and the decoys around it."""

from __future__ import annotations

import subprocess

import pytest

from kataha.services.siblings import (
    analyse,
    guard_tokens,
    parallel_files,
    security_commits,
)
from kataha.util.git import Repo


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "net").mkdir()
    # Two parallel transports: tcp gets the guard, ws does not.
    (p / "net" / "tcp_read.c").write_text("void f(char *b, int n) {\n  if (n > 4096) return;\n  memcpy(b, b, n);\n}\n")
    (p / "net" / "ws_read.c").write_text("void f(char *b, int n) {\n  memcpy(b, b, n);\n}\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "initial transports")
    return p


def test_guard_tokens_reads_only_added_lines():
    diff = (
        "--- a/x.c\n+++ b/x.c\n"
        "-  memcpy(d, s, n);\n"
        "+  if (n > 4096) return;\n"
        "+  memcpy(d, s, n);\n"
    )
    tokens = guard_tokens(diff)
    assert any("if" in t for t in tokens)
    assert not any("memcpy" in t for t in tokens)


def test_guard_tokens_ignores_comment_lines():
    assert guard_tokens("+// if (n > 1) return;\n") == []


def test_parallel_files_finds_a_transport_variant(repo):
    sibs = parallel_files(Repo(str(repo)), "net/tcp_read.c")
    assert sibs == ["net/ws_read.c"]


def test_parallel_files_is_empty_without_a_variant(repo):
    assert parallel_files(Repo(str(repo)), "net/nothing.c") == []


def test_security_commits_matches_a_cve_subject(repo):
    (repo / "net" / "tcp_read.c").write_text("void f(void){}\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Fix CVE-2026-1234 bounds check in tcp_read")
    found = security_commits(Repo(str(repo)))
    assert found and found[0][1].startswith("Fix CVE-2026-1234")


def test_security_commits_ignores_a_feature_subject(repo):
    (repo / "net" / "tcp_read.c").write_text("void f(void){ return; }\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Add a shiny new feature")
    assert security_commits(Repo(str(repo))) == []


def test_analyse_flags_the_sibling_that_lacks_the_guard(repo):
    # The fix adds a second bound. The commit has to change the file, otherwise
    # there is no diff and therefore nothing to compare.
    (repo / "net" / "tcp_read.c").write_text(
        "void f(char *b, int n) {\n  if (n > 4096) return;\n"
        "  if (n > 8192) return -1;\n  memcpy(b, b, n);\n}\n"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Security: bound the length before memcpy")
    cands, stats = analyse(Repo(str(repo)))
    assert stats.security_commits == 1
    assert cands, "the unguarded sibling must surface"
    assert cands[0].sibling_file == "net/ws_read.c"
    assert cands[0].fixed_file == "net/tcp_read.c"
    assert cands[0].missing_tokens
    assert "parallel file" in cands[0].rationale


def test_analyse_is_quiet_when_both_siblings_are_guarded(repo):
    guard = (
        "void f(char *b, int n) {\n  if (n > 4096) return;\n"
        "  if (n > 8192) return -1;\n  memcpy(b, b, n);\n}\n"
    )
    (repo / "net" / "tcp_read.c").write_text(guard)
    (repo / "net" / "ws_read.c").write_text(guard)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Security: bound the length before memcpy")
    cands, _ = analyse(Repo(str(repo)))
    assert cands == []


def test_analyse_reports_no_tokens_instead_of_guessing(repo):
    (repo / "net" / "tcp_read.c").write_text("void f(void) { int x = 1; }\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Security: tidy up")
    cands, stats = analyse(Repo(str(repo)))
    assert cands == []
    assert any("no guard-shaped tokens" in n for n in stats.notes)