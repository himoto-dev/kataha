"""A failed git lookup must never read as "no release tag".

The first version of this measurement reported six Mosquitto CVEs as unfixed on
every published version. All six were fixed in tagged releases. The cause was a
wrong repository path: git failed, the failure produced empty output, and empty
output was interpreted as "on no tag" -- turning a broken lookup into the strongest
claim the tool can make.
"""

from __future__ import annotations

import subprocess

import pytest

from kataha.util.git import Repo, range_for_fix


def _git(path, *args):
    return subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True,
        check=True, encoding="utf-8", errors="replace",
    ).stdout.strip()


def test_a_missing_repository_is_unknown_not_unreleased(tmp_path):
    repo = Repo(str(tmp_path / "does-not-exist"))
    verdict = range_for_fix(repo, "deadbeef")
    assert verdict.unknown is True
    assert verdict.unreleased is False
    assert "could not be answered" in verdict.evidence


def test_a_missing_commit_is_unknown_not_unreleased(tmp_path):
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "a.txt").write_text("x\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "first")
    verdict = range_for_fix(Repo(str(p)), "0" * 40)
    assert verdict.unknown is True


def test_a_real_commit_on_no_tag_is_unreleased(tmp_path):
    """The genuine case still reports as unreleased."""
    p = tmp_path / "r"
    p.mkdir()
    _git(p, "init", "-b", "main")
    _git(p, "config", "user.email", "t@t")
    _git(p, "config", "user.name", "t")
    (p / "a.txt").write_text("x\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "first")
    sha = _git(p, "rev-parse", "HEAD")
    verdict = range_for_fix(Repo(str(p)), sha)
    assert verdict.unknown is False
    assert verdict.unreleased is True


def test_tags_containing_returns_none_on_failure(tmp_path):
    assert Repo(str(tmp_path / "nope")).tags_containing("abc") is None
