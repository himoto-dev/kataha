"""Programme selection: prohibition beats every other signal."""

from __future__ import annotations

import pytest

from kataha.core.models import Severity
from kataha.ports.platform import Program
from kataha.services.select import assess, policy_allows_automation, rank


def _prog(**kw):
    base = dict(platform="hackerone", handle="p", name="P", offers_bounty=True,
                max_severity=Severity.CRITICAL, submission_state="open")
    base.update(kw)
    return Program(**base)


# -- policy parsing --------------------------------------------------------


def test_silence_is_not_prohibition():
    allowed, forbids, explicit = policy_allows_automation("Report bugs to us.")
    assert allowed is True and forbids is False and explicit is False


@pytest.mark.parametrize("text", [
    "Please do not run automated scanners against production.",
    "No automated scanning is permitted.",
    "Automated scanners are prohibited.",
    "We prohibit the use of automated tools.",
    "Do not use scanners.",
])
def test_prohibitions_are_detected(text):
    allowed, forbids, _ = policy_allows_automation(text)
    assert forbids is True
    assert allowed is False


@pytest.mark.parametrize("text", [
    "Automated scanning is allowed on staging.",
    "You may run automated scanners against your own test accounts.",
])
def test_explicit_permission_is_detected(text):
    _, forbids, explicit = policy_allows_automation(text)
    assert explicit is True and forbids is False


# -- scoring ---------------------------------------------------------------


def test_a_prohibition_cannot_be_outranked():
    forbidden = _prog(policy="No automated scanning is permitted.",
                      gold_standard_safe_harbor=True, open_scope=True,
                      started_accepting_at="2026-10-01T00:00:00Z")
    assert assess(forbidden).allowed is False
    assert assess(forbidden).score == 0.0
    assert rank([forbidden]) == []


def test_a_fresh_programme_outranks_an_old_one():
    fresh = _prog(handle="new", started_accepting_at="2026-09-01T00:00:00Z")
    old = _prog(handle="old", started_accepting_at="2013-11-06T00:00:00Z")
    ranked = rank([old, fresh])
    assert [a.program.handle for a in ranked] == ["new", "old"]


def test_safe_harbour_raises_the_score():
    with_harbour = _prog(handle="a", gold_standard_safe_harbor=True)
    without = _prog(handle="b")
    assert assess(with_harbour).score > assess(without).score


def test_explicit_permission_raises_the_score():
    explicit = _prog(handle="a", policy="Automated scanning is allowed.")
    silent = _prog(handle="b", policy="Send us bugs.")
    assert assess(explicit).score > assess(silent).score
    assert assess(explicit).allows_explicitly is True


def test_closed_submission_is_penalised():
    open_p = _prog(handle="a", submission_state="open")
    closed_p = _prog(handle="b", submission_state="disabled")
    assert assess(open_p).score > assess(closed_p).score


def test_limit_is_respected():
    progs = [_prog(handle=f"p{i}") for i in range(5)]
    assert len(rank(progs, limit=2)) == 2
