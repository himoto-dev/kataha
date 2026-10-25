"""Checking a vendor's claim: the fix must be in the version they name.

The first version of this compared commits[0] with products[0] and manufactured two
discrepancies in labstack/echo. An advisory lists one commit per maintained line, so
the v5 fix was being tested against the v4 tag.
"""

from __future__ import annotations

import subprocess

import pytest

from kataha.core.models import Advisory, FixCommit
from kataha.services.claimcheck import check, tag_candidates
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
    (p / "a.txt").write_text("v4 fix\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "fix for 4.x")
    _git(p, "tag", "v4.16.1")
    (p / "a.txt").write_text("v5 fix\n")
    _git(p, "add", ".")
    _git(p, "commit", "-m", "fix for 5.x")
    _git(p, "tag", "v5.4.1")
    return p


def _adv(shas):
    return Advisory(
        ident="GHSA-test", summary="s",
        fix_commits=[FixCommit(sha=s, repo="labstack/echo", url="") for s in shas],
    )


# -- tag spellings ---------------------------------------------------------


def test_both_common_tag_spellings_are_tried():
    got = tag_candidates("1.2.3")
    assert got[0] == "1.2.3"
    assert "v1.2.3" in got


def test_release_branch_spellings_are_also_tried():
    """Some projects tag release-1.2.3 or 1.2.3-release."""
    got = tag_candidates("1.2.3")
    assert "release-1.2.3" in got
    assert "1.2.3-release" in got


def test_an_at_qualified_version_yields_the_bare_version():
    assert "1.2.3" in tag_candidates("@scope/pkg@1.2.3")


def test_empty_version_yields_no_candidates():
    assert tag_candidates("") == []


# -- the check -------------------------------------------------------------


def test_a_claim_holds_when_any_listed_commit_is_in_the_tag(repo):
    """The regression: the v5 commit must not fail the v4 claim."""
    v4 = _git(repo, "rev-parse", "v4.16.1")
    v5 = _git(repo, "rev-parse", "v5.4.1")
    result = check(_adv([v5, v4]), Repo(str(repo)), "4.16.1")
    assert result.verdict == "in_tag"
    assert result.is_discrepancy is False


def test_a_claim_fails_when_no_listed_commit_is_in_the_tag(repo):
    v5 = _git(repo, "rev-parse", "v5.4.1")
    result = check(_adv([v5]), Repo(str(repo)), "4.16.1")
    assert result.verdict == "not_in_tag"
    assert result.is_discrepancy is True
    assert "none of" in result.detail


def test_a_missing_tag_is_reported_as_such(repo):
    v4 = _git(repo, "rev-parse", "v4.16.1")
    result = check(_adv([v4]), Repo(str(repo)), "9.9.9")
    assert result.verdict == "no_such_tag"


def test_an_unknown_commit_is_uncertain_not_a_discrepancy(repo):
    result = check(_adv(["0" * 40]), Repo(str(repo)), "4.16.1")
    assert result.verdict == "unknown"
    assert result.is_discrepancy is False


def test_an_advisory_without_commits_is_not_checked(repo):
    assert check(_adv([]), Repo(str(repo)), "4.16.1") is None
