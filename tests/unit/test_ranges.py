"""Measuring an advisory's range from the repository rather than its prose."""

from __future__ import annotations

import subprocess

import pytest

from kataha.core.models import Advisory, FixCommit
from kataha.services.ranges import fix_commits_of, measure, unreleased_first
from kataha.util.git import Repo


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True,
        check=True, encoding="utf-8", errors="replace",
    ).stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "a.txt").write_text("one\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "first")
    return p


def _adv(ident="CVE-2026-0001", sha="", fix=True):
    return Advisory(
        ident=ident,
        summary="s",
        fix_commits=[FixCommit(sha=sha, repo="o/r", url="")] if fix else [],
    )


def test_fix_commits_are_deduplicated():
    a = Advisory(ident="x", summary="s",
                 fix_commits=[FixCommit(sha="abc", repo="o/r", url=""), FixCommit(sha="abc", repo="o/r", url="")])
    assert fix_commits_of(a) == ["abc"]


def test_an_advisory_without_a_fix_commit_yields_nothing():
    assert fix_commits_of(_adv(fix=False)) == []


def test_a_fix_on_a_tag_is_measured_as_released(repo):
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "v1.0")
    findings, stats = measure([_adv(sha=sha)], {"*": Repo(str(repo))})
    assert stats.checked == 1
    assert stats.released == 1 and stats.unreleased == 0
    assert findings[0].fixed_in == "v1.0"


def test_a_fix_on_no_tag_is_measured_as_unreleased(repo):
    """This is the case worth reporting: every published version is still affected."""
    sha = _git(repo, "rev-parse", "HEAD")
    findings, stats = measure([_adv(sha=sha)], {"*": Repo(str(repo))})
    assert stats.unreleased == 1
    assert findings[0].unreleased is True
    assert findings[0].unknown is False
    assert "lead, not a conclusion" in findings[0].evidence


def test_a_missing_checkout_is_counted_not_crashed():
    findings, stats = measure([_adv(sha="deadbeef")], {})
    assert findings == []
    assert stats.unreadable == 1
    assert any("no local checkout" in n for n in stats.notes)


def test_unreleased_findings_sort_first():
    from kataha.services.ranges import RangeFinding

    released = RangeFinding("a", "r", "s", "v1", False, "e")
    unreleased = RangeFinding("b", "r", "s", None, True, "e")
    assert [f.advisory_id for f in unreleased_first([released, unreleased])] == ["b", "a"]
