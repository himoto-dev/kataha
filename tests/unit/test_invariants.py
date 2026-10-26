"""An invariant is only useful if its three states stay three.

The value of asking a relation instead of matching a string is that the violation
is the evidence. That only holds if a relation that could not be evaluated says so
rather than passing.
"""

from __future__ import annotations

import pytest

from kataha.services.invariants import (
    REGISTRY,
    Invariant,
    Sample,
    Verdict,
    by_id,
    evaluate,
    summarise,
)


def _run(ident, samples):
    return evaluate(by_id(ident), [Sample(n, v) for n, v in samples])


def test_a_matching_length_holds():
    verdict = _run("content_length_equals_body", [("a", (100, 100))])
    assert verdict.holds is True
    assert verdict.violated is False


def test_a_truncated_body_is_a_violation_and_names_the_sample():
    verdict = _run("content_length_equals_body", [("a", (100, 60))])
    assert verdict.holds is False
    assert "a" in verdict.detail


def test_an_undeclared_length_is_skipped_not_failed():
    verdict = _run("content_length_equals_body", [("a", (None, 60))])
    assert verdict.holds is True


def test_a_page_larger_than_requested_is_a_violation():
    verdict = _run("page_size_respected", [("p0", (50, 100))])
    assert verdict.holds is False
    assert "asked 50, got 100" in verdict.detail


def test_a_page_within_the_limit_holds():
    verdict = _run("page_size_respected", [("p0", (100, 100))])
    assert verdict.holds is True


def test_one_sample_cannot_settle_a_two_sample_invariant():
    verdict = _run("equal_inputs_equal_output", [("only", "one")])
    assert verdict.holds is None
    assert verdict.unsettled is True
    assert "needs 2" in verdict.detail


def test_two_identical_spellings_hold():
    verdict = _run("equal_inputs_equal_output", [("a", "x"), ("b", "x")])
    assert verdict.holds is True


def test_two_different_spellings_are_a_violation():
    verdict = _run("equal_inputs_equal_output", [("upper", "A"), ("lower", "a")])
    assert verdict.holds is False


def test_a_listed_resource_that_does_not_resolve_is_a_violation():
    verdict = _run("listed_resources_resolve", [("a", 200), ("b", 404)])
    assert verdict.holds is False
    assert "b" in verdict.detail


def test_a_stable_value_holds_and_a_changing_one_does_not():
    stable = _run("repeated_read_is_stable", [("r1", "v"), ("r2", "v")])
    assert stable.holds is True
    changing = _run("repeated_read_is_stable", [("r1", "v1"), ("r2", "v2")])
    assert changing.holds is False


def test_a_prefix_that_is_not_enforced_is_a_violation():
    verdict = _run("prefix_is_required", [("x", (200, 200))])
    assert verdict.holds is False


def test_an_enforced_prefix_holds():
    verdict = _run("prefix_is_required", [("x", (200, 404))])
    assert verdict.holds is True


def test_a_failing_check_becomes_unsettled_not_a_violation():
    broken = Invariant(
        id="broken",
        statement="always raises",
        why="test",
        check=lambda samples: 1 / 0,
    )
    verdict = evaluate(broken, [Sample("a", 1)])
    assert verdict.holds is None
    assert "check failed" in verdict.detail


def test_every_registered_invariant_has_a_statement_and_a_reason():
    for invariant in REGISTRY:
        assert invariant.statement.strip(), invariant.id
        assert invariant.why.strip(), invariant.id


def test_the_summary_keeps_violated_and_unsettled_apart():
    verdicts = [
        Verdict("a", "s", True),
        Verdict("b", "s", False),
        Verdict("c", "s", None),
    ]
    data = summarise(verdicts)
    assert data["held"] == 1
    assert data["violated"] == ["b"]
    assert data["unsettled"] == ["c"]


def test_an_unknown_invariant_is_an_error_not_a_silent_pass():
    with pytest.raises(KeyError):
        by_id("no-such-invariant")


def test_an_image_that_is_markup_is_a_violation():
    verdict = _run("declared_type_matches_content", [
        ("a", ("image/png", "<!doctype html><html></html>"))])
    assert verdict.holds is False
    assert "markup" in verdict.detail


def test_a_real_image_holds():
    verdict = _run("declared_type_matches_content", [
        ("a", ("image/svg+xml", "<svg xmlns=""></svg>"))])
    assert verdict.holds is True


def test_json_declared_as_html_is_a_violation():
    verdict = _run("declared_type_matches_content", [
        ("a", ("text/html", '{"a":1}'))])
    assert verdict.holds is False


def test_an_empty_body_cannot_be_judged():
    verdict = _run("declared_type_matches_content", [("a", ("image/png", ""))])
    assert verdict.holds is True


def test_a_trailing_slash_difference_is_a_violation():
    verdict = _run("trailing_slash_equivalent", [("with", (200, 100)), ("without", (301, 0))])
    assert verdict.holds is False


def test_identical_trailing_slash_holds():
    verdict = _run("trailing_slash_equivalent", [("with", (200, "html")), ("without", (200, "html"))])
    assert verdict.holds is True


def test_the_same_status_and_shape_holds_even_when_the_body_differs():
    """A 404 that echoes the path it was asked for is one response, not two.

    236 bytes against 235 was reported as a broken equation. The body was the same
    JSON with a different string inside it, and the comparison was on length.
    """
    verdict = _run("trailing_slash_equivalent",
                   [("with /", (404, "json")), ("without /", (404, "json"))])
    assert verdict.holds is True


def test_a_case_difference_is_a_violation():
    verdict = _run("case_equivalent", [("upper", (200, 100)), ("lower", (404, 0))])
    assert verdict.holds is False


def test_a_page_larger_than_the_collection_is_a_violation():
    verdict = _run("page_within_total", [("p0", (120, 100))])
    assert verdict.holds is False


def test_a_page_within_the_collection_holds():
    verdict = _run("page_within_total", [("p0", (100, 100))])
    assert verdict.holds is True



def test_pages_that_add_up_hold():
    verdict = _run("pages_sum_to_total", [("list", (100, 100))])
    assert verdict.holds is True


def test_pages_that_do_not_add_up_are_a_violation():
    verdict = _run("pages_sum_to_total", [("list", (95, 100))])
    assert verdict.holds is False
    assert "95" in verdict.detail


def test_a_repeated_item_across_pages_is_a_violation():
    verdict = _run("no_duplicates_across_pages", [("all", [
        "a", "b", "a"])])
    assert verdict.holds is False
    assert "1 repeats" in verdict.detail


def test_distinct_items_hold():
    verdict = _run("no_duplicates_across_pages", [("all", [
        "a", "b", "c"])])
    assert verdict.holds is True


def test_items_after_an_empty_page_are_a_violation():
    verdict = _run("empty_page_ends_the_list", [
        ("p0", 10), ("p1", 0), ("p2", 5)])
    assert verdict.holds is False
    assert "p2" in verdict.detail


def test_a_list_that_ends_at_the_empty_page_holds():
    verdict = _run("empty_page_ends_the_list", [
        ("p0", 10), ("p1", 0)])
    assert verdict.holds is True

