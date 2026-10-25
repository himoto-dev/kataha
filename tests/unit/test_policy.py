"""Scope policy tests.

This is the gate in front of every scanner, so the tests are adversarial: each
one states a way a scanner could leave scope and asserts it is refused.
"""

from __future__ import annotations

import pytest

from kataha.core.policy import AssetKind, Scope, normalize_host


def _scope(*assets, exclusions=()):
    s = Scope(handle="demo")
    for a in assets:
        s.add_asset(a)
    for e in exclusions:
        s.add_exclusion(e)
    return s


def test_empty_scope_denies_everything():
    """Fail closed. An unparsed programme must never become a licence."""
    s = Scope()
    assert s.is_empty
    d = s.allows("example.com")
    assert d.allowed is False
    assert "fail closed" in d.reason


def test_empty_target_is_denied():
    s = _scope("example.com")
    assert s.allows("").allowed is False
    assert s.allows("   ").allowed is False


def test_exact_domain_match():
    s = _scope("example.com")
    assert s.allows("example.com").allowed
    assert s.allows("https://example.com/path?q=1").allowed
    assert s.allows("EXAMPLE.COM").allowed
    assert not s.allows("other.com").allowed


def test_trailing_dot_is_the_same_host():
    s = _scope("example.com")
    assert s.allows("example.com.").allowed


def test_wildcard_does_not_cover_the_apex():
    """*.example.com has not scoped example.com. Assuming it has is how
    scanners leave scope."""
    s = _scope("*.example.com")
    assert s.allows("a.example.com").allowed
    assert not s.allows("example.com").allowed


def test_wildcard_does_not_match_a_lookalike_suffix():
    s = _scope("*.example.com")
    assert not s.allows("notexample.com").allowed
    assert not s.allows("example.com.evil.net").allowed


def test_wildcard_depth_is_configurable():
    deep = _scope("*.example.com")
    assert deep.allows("a.b.example.com").allowed

    shallow = Scope(allow_deep_wildcards=False)
    shallow.add_asset("*.example.com")
    assert shallow.allows("a.example.com").allowed
    assert not shallow.allows("a.b.example.com").allowed


def test_subdomain_is_not_covered_by_an_apex_rule():
    s = _scope("example.com")
    assert not s.allows("a.example.com").allowed


def test_exclusion_beats_inclusion():
    s = _scope("example.com", exclusions=["example.com"])
    d = s.allows("example.com")
    assert d.allowed is False
    assert "excluded" in d.reason


def test_exclusion_by_wildcard_overrides_an_included_subdomain():
    s = _scope("a.example.com", exclusions=["*.example.com"])
    assert not s.allows("a.example.com").allowed


def test_ip_and_cidr():
    s = _scope("10.0.0.0/24", "192.0.2.7")
    assert s.allows("10.0.0.5").allowed
    assert s.allows("https://10.0.0.9/x").allowed
    assert s.allows("192.0.2.7").allowed
    assert not s.allows("192.0.2.8").allowed
    assert not s.allows("10.0.1.5").allowed


def test_port_is_ignored_for_host_matching():
    s = _scope("example.com")
    assert s.allows("example.com:8443").allowed
    assert s.allows("https://example.com:8443/x").allowed


def test_unlisted_host_is_denied_with_a_clear_reason():
    s = _scope("example.com")
    d = s.allows("evil.net")
    assert d.allowed is False
    assert d.reason == "not listed in scope"


def test_normalize_host_handles_urls_ports_and_case():
    assert normalize_host("HTTPS://Example.COM:443/Path") == "example.com"
    assert normalize_host("example.com.") == "example.com"
    assert normalize_host("example.com:8080") == "example.com"
    assert normalize_host("") == ""


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("*.example.com", AssetKind.WILDCARD),
        ("10.0.0.0/24", AssetKind.CIDR),
        ("192.0.2.1", AssetKind.IP),
        ("https://example.com", AssetKind.URL),
        ("example.com", AssetKind.DOMAIN),
    ],
)
def test_kind_guessing(raw, expected):
    from kataha.core.policy import _guess_kind

    assert _guess_kind(raw) is expected