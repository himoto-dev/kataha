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


# ---- the probes added after a coverage census -------------------------------
# Fourteen of nineteen patterns now have a question a host can answer. The five
# that do not -- boundary_missing, null_unchecked, send_recv_asymmetry,
# spec_divergence, verify_consume_mismatch -- are shapes of code, not shapes of a
# response, and pretending otherwise would produce probes that always pass.


def test_the_web_reachable_patterns_all_have_probes():
    for pattern in ("object_substitution", "timing_window", "sibling_omission",
                    "error_swallowed", "default_danger", "state_desync",
                    "authz_gap"):
        assert for_pattern(pattern), pattern


def test_the_unreachable_patterns_are_named_not_hidden():
    """Five patterns describe code, not a response. Saying so is the honest state."""
    code_shapes = {"boundary_missing", "null_unchecked",
                   "send_recv_asymmetry", "spec_divergence",
                   "verify_consume_mismatch"}
    missing = set(uncovered(list(PATTERNS)))
    assert missing == code_shapes, missing


def test_every_added_hypothesis_can_be_refuted():
    for pattern in ("object_substitution", "timing_window"):
        for h in for_pattern(pattern):
            assert h.refuted_by.strip()
            assert h.probe.strip()
