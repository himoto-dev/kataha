"""Discovery is gated, and an empty answer is not an answer.

crt.sh returns names a programme never wrote down. The gate decides which may be
touched; a name it refuses is counted rather than dropped so the reader can see the
gate working. An apex normalised badly asks about a string ending in a star, receives
nothing, and the nothing reads as "no subdomains exist".
"""

from __future__ import annotations

import pytest

from kataha.core.policy import Scope
from kataha.services.ctrecon import apex_of, discover

ROWS = [
    {"name_value": "a.example.com\nb.example.com"},
    {"common_name": "c.example.com"},
    {"name_value": "*.example.com"},
    {"name_value": "outside.example.net"},
    {"name_value": "blocked.example.com"},
]


class _Adapter:
    def lookup(self, apex, include_subdomains=True):
        return ROWS


def _scope() -> Scope:
    s = Scope()
    s.add_asset("*.example.com", kind="wildcard")
    s.add_exclusion("blocked.example.com")
    return s


def test_the_apex_is_read_from_every_shape_a_programme_uses():
    assert apex_of("*.example.com") == "example.com"
    assert apex_of("www.fing.com*") == "www.fing.com"
    assert apex_of("https://x.example.com/path*") == "x.example.com"


@pytest.mark.parametrize("raw", ["", "*", "notahost"])
def test_something_that_is_not_a_name_has_no_apex(raw):
    assert apex_of(raw) == ""


def test_discovery_keeps_only_what_the_gate_allows():
    d = discover("example.com", _scope(), set(), _Adapter())
    assert "a.example.com" in d.in_scope
    assert "outside.example.net" not in d.in_scope


def test_an_exclusion_is_refused_not_merely_absent():
    d = discover("example.com", _scope(), set(), _Adapter())
    assert "blocked.example.com" in d.refused


def test_a_wildcard_does_not_cover_its_own_apex():
    d = discover("example.com", _scope(), set(), _Adapter())
    assert "example.com" in d.refused


def test_names_already_listed_are_not_reported_as_new():
    d = discover("example.com", _scope(), {"a.example.com"}, _Adapter())
    assert "a.example.com" not in d.new
    assert "a.example.com" in d.already_listed


def test_a_lookup_failure_is_an_error_not_an_empty_result():
    class _Broken:
        def lookup(self, apex, include_subdomains=True):
            from kataha.core.errors import AdapterError

            raise AdapterError("crt.sh returned 503")

    d = discover("example.com", _scope(), set(), _Broken())
    assert d.error != ""
    assert d.names == []
