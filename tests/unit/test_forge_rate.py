"""A spent rate limit must fail immediately, not after retrying with sleeps."""

from __future__ import annotations

import time

import pytest

from kataha.adapters.forge import github
from kataha.core.errors import AdapterError


@pytest.fixture(autouse=True)
def _clear():
    github._RATE_STATE.clear()
    yield
    github._RATE_STATE.clear()


def test_a_spent_budget_raises_immediately(monkeypatch):
    monkeypatch.setattr(github, "_rate_ok", lambda timeout=10.0: (False, 1200.0))
    started = time.time()
    with pytest.raises(AdapterError) as exc:
        github.GitHubForge(_Cache({})).commit_patch("o/r", "abc")
    assert "rate limit exhausted" in str(exc.value)
    assert time.time() - started < 1.0


def test_the_message_says_when_it_resets(monkeypatch):
    monkeypatch.setattr(github, "_rate_ok", lambda timeout=10.0: (False, 900.0))
    with pytest.raises(AdapterError) as exc:
        github.GitHubForge(_Cache({})).commit_patch("o/r", "abc")
    assert "900" in str(exc.value)


def test_a_budget_permits_the_request(monkeypatch):
    monkeypatch.setattr(github, "_rate_ok", lambda timeout=10.0: (True, 0.0))
    assert github.GitHubForge(_Cache({"files": [{"patch": "a"}]})).commit_patch("o/r", "abc") == "a"


class _Cache:
    def __init__(self, payload):
        self.payload = payload

    def build(self, base, **kwargs):
        return base

    def get_json(self, url, offline=False, headers=None):
        return self.payload
