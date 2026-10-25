"""Commit patch fetching: shape of the request and the offline failure mode."""

from __future__ import annotations

import pytest

import pytest

from kataha.adapters.forge import github
from kataha.adapters.forge.github import GitHubForge
from kataha.core.errors import AdapterError


@pytest.fixture(autouse=True)
def _budget():
    # These tests exercise the request shape, not the quota. Without a budget
    # the forge fails fast on the real rate limit and every test errors.
    github._RATE_STATE["core"] = (True, 0.0)
    yield
    github._RATE_STATE.clear()


class _Cache:
    def __init__(self, payload):
        self.payload = payload
        self.seen = None

    def build(self, base, **kwargs):
        return base

    def get_json(self, url, offline=False, headers=None):
        self.seen = url
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


def test_patches_are_concatenated_across_files():
    cache = _Cache({"files": [{"patch": "a"}, {"patch": "b"}]})
    assert GitHubForge(cache).commit_patch("o/r", "abc") == "a\nb"


def test_files_without_a_patch_are_skipped():
    cache = _Cache({"files": [{"patch": "a"}, {"filename": "bin"}]})
    assert GitHubForge(cache).commit_patch("o/r", "abc") == "a"


def test_a_missing_repo_is_rejected_before_any_request():
    with pytest.raises(AdapterError):
        GitHubForge(_Cache({})).commit_patch("", "abc")


def test_a_missing_sha_is_rejected():
    with pytest.raises(AdapterError):
        GitHubForge(_Cache({})).commit_patch("o/r", "")


def test_the_url_names_the_commit():
    cache = _Cache({"files": []})
    GitHubForge(cache).commit_patch("owner/name", "deadbeef")
    assert "owner/name" in cache.seen and "deadbeef" in cache.seen


def test_changed_files_are_listed():
    cache = _Cache({"files": [{"filename": "a.js"}, {"filename": "b.js"}]})
    assert GitHubForge(cache).changed_files("o/r", "abc") == ["a.js", "b.js"]
