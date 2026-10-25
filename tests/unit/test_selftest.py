"""Positive controls: a dead rule must be reported, not hidden."""

from __future__ import annotations

import pytest

from kataha.services import selftest
from kataha.services.selftest import Control, broken, report, run_controls


def test_every_rule_fires_on_its_control():
    checks = run_controls()
    dead = broken(checks)
    assert dead == [], [f"{c.name}: {c.detail}" for c in dead]


def test_controls_cover_each_rule():
    names = {c.rule for c in run_controls()}
    assert names == {
        "cors_credentials_reflection",
        "exposed_secret",
        "exposed_credential_pair",
        "weak_cookie",
        "subdomain_takeover",
        "jsassets",
    }


def test_a_dead_rule_is_detected(monkeypatch):
    """Simulate a rule that stopped matching and confirm the harness notices."""
    original = selftest._cors_observation

    def no_cors():
        return selftest.Observation(url="https://control.invalid/cors", status=200)

    monkeypatch.setattr(selftest, "_cors_observation", no_cors)
    checks = selftest.run_controls()
    dead = broken(checks)
    assert [c.rule for c in dead] == ["cors_credentials_reflection"]
    monkeypatch.setattr(selftest, "_cors_observation", original)


def test_unquoted_script_src_is_a_control():
    """The bug that hid fifteen scripts must stay covered."""
    html = '<script type=module src=/vite/app.js></script>'
    assert selftest.script_urls("https://control.invalid/", html) == [
        "https://control.invalid/vite/app.js"
    ]


def test_report_says_dead_when_a_rule_fails():
    checks = [Control("x", "r", False, "did not fire")]
    text = report(checks)
    assert "DEAD" in text
    assert "would mean nothing" in text


def test_report_says_ok_when_all_pass():
    text = report([Control("x", "r", True, "fired")])
    assert "DEAD" not in text
    assert "1/1 passing" in text
