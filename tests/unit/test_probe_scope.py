"""The probe command must use the same scope implementation as everything else.

tuleasiakkaaksi.posti.fi was rejected as out of scope by a hand-rolled suffix
comparison, because the programme lists it as https://tuleasiakkaaksi.posti.fi
and the command was given the bare host. The Scope class already strips schemes,
handles wildcards and honours exclusions, and it said the host was allowed.

A gate that refuses a permitted host is as wrong as one that permits a forbidden
host, and the second kind gets noticed while the first quietly removes targets.
"""

from __future__ import annotations

from kataha.core.policy import Scope


def _scope(identifiers, exclusions=()):
    scope = Scope()
    for identifier in identifiers:
        scope.add_asset(identifier, kind="url")
    for exclusion in exclusions:
        scope.add_exclusion(exclusion)
    return scope


def test_a_scheme_in_the_asset_does_not_hide_the_host():
    scope = _scope(["https://tuleasiakkaaksi.posti.fi"])
    assert scope.allows("tuleasiakkaaksi.posti.fi").allowed is True


def test_a_bare_host_asset_still_matches():
    scope = _scope(["api.example.com"])
    assert scope.allows("api.example.com").allowed is True


def test_a_wildcard_covers_a_subdomain_but_not_the_apex():
    scope = _scope(["*.example.com"])
    assert scope.allows("a.example.com").allowed is True
    assert scope.allows("example.com").allowed is False


def test_an_exclusion_beats_an_inclusion():
    scope = _scope(["*.example.com"], ["blocked.example.com"])
    assert scope.allows("blocked.example.com").allowed is False


def test_an_unrelated_host_is_refused():
    scope = _scope(["https://tuleasiakkaaksi.posti.fi"])
    assert scope.allows("booking.mjrtheatres.com").allowed is False


def test_a_refusal_carries_a_reason():
    decision = _scope(["a.example.com"]).allows("b.example.com")
    assert decision.allowed is False
    assert getattr(decision, "reason", "") != ""
