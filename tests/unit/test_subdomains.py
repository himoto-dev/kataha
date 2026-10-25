"""CT output to a scoped host list: keep what the scope covers, drop the rest."""

from __future__ import annotations

from kataha.services.subdomains import collect, names_from_crtsh


def _payload(*values):
    return [{"name_value": v} for v in values]


def test_names_are_split_on_newlines():
    got = names_from_crtsh([{"name_value": "a.example.com\nb.example.com"}])
    assert got == {"a.example.com", "b.example.com"}


def test_common_name_is_also_read():
    assert names_from_crtsh([{"common_name": "c.example.com"}]) == {"c.example.com"}


def test_one_label_under_the_apex_is_in_scope():
    r = collect("example.com", _payload("api.example.com"))
    assert r.in_scope == ["api.example.com"]


def test_the_apex_itself_is_in_scope():
    r = collect("example.com", _payload("example.com"))
    assert r.in_scope == ["example.com"]


def test_two_labels_down_is_out_of_scope():
    """*.example.com does not cover a.b.example.com."""
    r = collect("example.com", _payload("a.b.example.com"))
    assert r.in_scope == []
    assert r.dropped_out_of_scope == 1


def test_a_lookalike_domain_is_dropped():
    """notexample.com is not example.com and must never be touched."""
    r = collect("example.com", _payload("notexample.com", "example.com.evil.net"))
    assert r.in_scope == []
    assert r.dropped_out_of_scope == 2


def test_wildcard_entries_are_counted_not_probed():
    r = collect("example.com", _payload("*.example.com"))
    assert r.in_scope == []
    assert r.dropped_wildcard == 1


def test_invalid_labels_are_dropped():
    r = collect("example.com", _payload("bad_label.example.com", "-x.example.com"))
    assert r.in_scope == []
    assert r.dropped_invalid == 2


def test_duplicates_collapse_and_order_is_stable():
    r = collect("example.com", _payload("b.example.com", "a.example.com", "b.example.com"))
    assert r.in_scope == ["a.example.com", "b.example.com"]


def test_empty_payload_is_not_an_error():
    r = collect("example.com", [])
    assert r.seen == 0 and r.in_scope == []
