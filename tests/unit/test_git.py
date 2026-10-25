"""Git helper tests against a real temporary repository."""

from __future__ import annotations

import subprocess

import pytest

from kataha.util.git import Repo, range_for_fix


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args],
        capture_output=True, text=True, check=True,
    ).stdout.strip()


@pytest.fixture()
def repo(tmp_path):
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "a.c").write_text("one\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "first")
    return p


def test_changed_files_lists_what_the_commit_touched(repo):
    (repo / "b.c").write_text("two\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add b")
    sha = _git(repo, "rev-parse", "HEAD")
    assert Repo(str(repo)).changed_files(sha) == ["b.c"]


def test_tags_containing_is_empty_before_a_tag_exists(repo):
    sha = _git(repo, "rev-parse", "HEAD")
    assert Repo(str(repo)).tags_containing(sha) == []


def test_range_for_fix_reports_unreleased_when_no_tag_contains_it(repo):
    sha = _git(repo, "rev-parse", "HEAD")
    verdict = range_for_fix(Repo(str(repo)), sha)
    assert verdict.fixed_in is None
    assert verdict.unreleased is True
    assert verdict.needs_content_check is True
    assert "lead, not a conclusion" in verdict.evidence


def test_range_for_fix_reports_the_first_release(repo):
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "v1.0.0")
    verdict = range_for_fix(Repo(str(repo)), sha)
    assert verdict.fixed_in == "v1.0.0"
    assert verdict.unreleased is False
    assert "v1.0.0" in verdict.evidence


def test_is_ancestor_distinguishes_branches(repo):
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "c.c").write_text("three\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "second")
    r = Repo(str(repo))
    assert r.is_ancestor(first, "HEAD") is True
    assert r.is_ancestor(_git(repo, "rev-parse", "HEAD"), first) is False