"""Taxonomy tests.

Two jobs. First, the classifier must be deterministic and narrow. Second -- and
this is the one that keeps the taxonomy honest -- it must reproduce the shapes of
the defects actually found in this project. A taxonomy that cannot describe its
own history is decoration.
"""

from __future__ import annotations

import pytest

from kataha.core.taxonomy import PATTERNS, classify, classify_cwe, classify_text


def test_pattern_keys_are_stable_and_unique():
    assert len(PATTERNS) >= 10
    assert len({p.key for p in PATTERNS.values()}) == len(PATTERNS)
    for key, p in PATTERNS.items():
        assert key == p.key
        assert p.name and p.observable and p.traversal


def test_every_pattern_carries_a_traversal():
    """A pattern without a traversal is a label, not a hunting method."""
    for p in PATTERNS.values():
        assert len(p.traversal) > 40, p.key
        assert len(p.prose) >= 1, p.key


def test_cwe_mapping_is_bidirectional_consistent():
    for key, p in PATTERNS.items():
        for cwe in p.cwes:
            assert key in classify_cwe(cwe), (key, cwe)


@pytest.mark.parametrize(
    "cwe,expected",
    [
        ("CWE-476", "null_unchecked"),
        ("CWE-125", "boundary_missing"),
        ("CWE-787", "boundary_missing"),
        ("CWE-862", "authz_gap"),
        ("CWE-347", "verify_consume_mismatch"),
        ("CWE-754", "error_swallowed"),
        ("CWE-436", "send_recv_asymmetry"),
    ],
)
def test_cwe_hits_map_to_expected_pattern(cwe, expected):
    assert expected in classify_cwe(cwe)


def test_unknown_cwe_yields_nothing():
    assert classify_cwe("CWE-99999") == []
    assert classify_cwe("") == []


def test_prose_produces_ranked_scores():
    text = (
        "The size limit was enforced only in the TCP path and not applied on the "
        "WebSocket transport, allowing an out-of-bounds allocation."
    )
    scored = dict(classify_text(text))
    assert "sibling_omission" in scored
    assert "boundary_missing" in scored
    assert scored["sibling_omission"] >= scored["boundary_missing"]


def test_empty_text_is_not_a_match():
    assert classify_text("") == []
    assert classify_text("   ") == []


def test_classify_combines_cwe_and_prose_without_losing_cwe_evidence():
    """Prose may add patterns; it must never erase a CWE-derived one."""
    scored = dict(classify(["CWE-476"], "noise about caching layers"))
    assert "null_unchecked" in scored


def test_classify_is_deterministic():
    text = "signature wrapping bypass in canonicalisation"
    a = classify(["CWE-347"], text)
    b = classify(["CWE-347"], text)
    assert a == b


@pytest.mark.parametrize(
    "label,cwes,summary,expected",
    [
        (
            "etcd alarm nil deref",
            ["CWE-476"],
            "An unknown alarm action causes a null pointer dereference and the "
            "server crashes.",
            "null_unchecked",
        ),
        (
            "mosquitto ws bypass",
            ["CWE-770"],
            "The packet size limit was checked only in the TCP path and not applied "
            "on the libwebsockets transport, allowing an unbounded allocation.",
            "sibling_omission",
        ),
        (
            "libxml2 c14n",
            ["CWE-754"],
            "The error is recorded but never read, so the function returns success "
            "with truncated output.",
            "error_swallowed",
        ),
        (
            "argo cd spec leak",
            ["CWE-862"],
            "No authorization check on the application read route exposes secret "
            "values to any authenticated user.",
            "authz_gap",
        ),
        (
            "keycloak xsw",
            ["CWE-347"],
            "Signature wrapping: the verified element differs from the consumed one.",
            "verify_consume_mismatch",
        ),
        (
            "rabbitmq stomp",
            ["CWE-1188"],
            "The documented default limit is ignored by default configuration.",
            "default_danger",
        ),
    ],
)
def test_taxonomy_reproduces_our_own_findings(label, cwes, summary, expected):
    """Ground truth: the classifier must describe defects we already found."""
    scored = dict(classify(cwes, summary))
    assert expected in scored, f"{label}: got {sorted(scored)}"
