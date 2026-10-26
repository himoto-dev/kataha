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


# ---- the corpus census of 3,418 advisories --------------------------------
# 307 distinct CWEs, 286 of which mapped to no pattern. Only 101 advisories
# (3.0%) carried a classification and the 3,066 OSV rows were 0.1% classified.
# Nine patterns were added from that census. They are marked in taxonomy.py as
# earned from frequency rather than from a defect this project verified, because
# frequency is not evidence.

CENSUS_CWES = (
    "CWE-79", "CWE-22", "CWE-502", "CWE-94", "CWE-287",
    "CWE-918", "CWE-78", "CWE-89", "CWE-352", "CWE-601",
    "CWE-362", "CWE-1333",
)


def test_the_census_classes_are_covered():
    """The CWEs that dominated the corpus and mapped to nothing."""
    for cwe in CENSUS_CWES:
        assert classify_cwe(cwe), cwe


def test_every_pattern_states_what_to_look_for_and_how_to_walk():
    for key, pattern in PATTERNS.items():
        assert pattern.name.strip(), key
        assert pattern.observable.strip(), key
        assert pattern.traversal.strip(), key
        assert pattern.cwes or pattern.prose, key


def test_a_cwe_hit_is_floor_evidence():
    """Prose cannot erase what the CWE already established."""
    scored = dict(classify(["CWE-476"], ""))
    assert "null_unchecked" in scored


def test_prose_can_add_a_pattern_the_cwe_did_not_name():
    scored = dict(classify([], "the server fetches an arbitrary URL supplied by the caller"))
    assert "server_fetches_url" in scored


def test_the_score_rises_with_the_number_of_alternatives_hit():
    one = dict(classify_text("xss"))
    many = dict(classify_text("xss and html injection and unescaped output"))
    assert many["markup_injection"] > one["markup_injection"]


def test_the_pattern_count_reflects_the_census_work():
    assert len(PATTERNS) >= 19
