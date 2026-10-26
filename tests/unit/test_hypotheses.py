"""A hypothesis that cannot be refuted is a slogan.

Each entry must name the answer that would make it false. A probe set without that
column produces rounds of confirmation and no information, because every result can
be read as support.

The gap matters too: a pattern the corpus can name but a host cannot be asked about
is a pattern with no probe, and `uncovered` exists so that gap is visible rather
than assumed away.
"""

from __future__ import annotations

from kataha.core.taxonomy import PATTERNS
from kataha.services.hypotheses import HYPOTHESES, for_pattern, ranked, uncovered


def test_every_hypothesis_states_its_refutation():
    for pattern, items in HYPOTHESES.items():
        for h in items:
            assert h.refuted_by.strip(), (pattern, h.statement)
            assert h.probe.strip(), (pattern, h.statement)
            assert h.statement.strip(), pattern


def test_a_hypothesis_is_keyed_by_its_own_pattern():
    for pattern, items in HYPOTHESES.items():
        for h in items:
            assert h.pattern == pattern, (pattern, h.pattern)


def test_ranked_orders_by_weight():
    ordered = ranked(list(HYPOTHESES))
    weights = [h.weight for h in ordered]
    assert weights == sorted(weights, reverse=True)


def test_an_unasked_pattern_yields_nothing_rather_than_guessing():
    assert for_pattern("no-such-pattern") == ()


def test_the_uncovered_list_names_real_patterns():
    missing = uncovered(list(PATTERNS))
    for key in missing:
        assert key in PATTERNS


def test_the_high_value_web_classes_have_probes():
    """SSRF, auth bypass and traversal are the classes worth a round each."""
    for pattern in ("server_fetches_url", "identity_assumed", "path_escape"):
        assert for_pattern(pattern), pattern


def test_no_probe_names_a_payload():
    """These are questions a visitor could ask, not attacks."""
    forbidden = ("<script", "..%2f", "UNION SELECT", "$(id)")
    for pattern, items in HYPOTHESES.items():
        for h in items:
            text = h.probe + h.statement
            for token in forbidden:
                assert token not in text, (pattern, token)
