"""A backport commit the advisory never names still counts as patched.

fast-uri shipped the 2.x fix as a separate commit with the same subject. The
advisory listed only the 3.x and 4.x commits, so "no listed commit is in v2.4.8"
was true and irrelevant: the tag contains the fix under a different hash.
"""

from __future__ import annotations

import subprocess

import pytest

from kataha.core.models import Advisory, FixCommit
from kataha.services.claimcheck import check
from kataha.util.git import Repo


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True,
        check=True, encoding="utf-8", errors="replace",
    ).stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    """Two divergent lines, one subject: the real backport shape."""
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "a.txt").write_text("old\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "initial")
    base_sha = _git(p, "rev-parse", "HEAD")

    # 3.x line on main
    (p / "a.txt").write_text("fixed for 3.x\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "fix: escape a first-segment colon")
    _git(p, "tag", "v3.1.9")

    # 2.x line forks before that fix
    _git(p, "checkout", "-b", "v2", base_sha)
    (p / "a.txt").write_text("fixed for 2.x\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "fix: escape a first-segment colon")
    _git(p, "tag", "v2.4.8")
    _git(p, "checkout", "main")
    return p

def _adv(sha):
    return Advisory(
        ident="CVE-2026-110725", summary="fast-uri scheme injection",
        fix_commits=[FixCommit(sha=sha, repo="fastify/fast-uri", url="")],
    )


def test_a_backport_with_the_same_subject_counts(repo):
    v3 = _git(repo, "rev-parse", "v3.1.9")
    result = check(_adv(v3), Repo(str(repo)), "2.4.8")
    assert result.verdict == "equivalent_commit"
    assert result.is_discrepancy is False
    assert "same subject" in result.detail


def test_a_tag_without_the_subject_is_still_a_discrepancy(repo):
    """The tag must not contain the fix at all: an ancestor of it, not a descendant."""
    v3 = _git(repo, "rev-parse", "v3.1.9")
    _git(repo, "tag", "v0.9.0", "main~1")   # the commit before the 3.x fix
    result = check(_adv(v3), Repo(str(repo)), "0.9.0")
    assert result.verdict == "not_in_tag"
    assert result.is_discrepancy is True
