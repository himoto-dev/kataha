"""Version ranges: the difference between "a fix exists" and "nothing is fixed"."""

from __future__ import annotations

import pytest

from kataha.core.models import Advisory, Severity
from kataha.services.versions import collect, in_range, parse_range, unfixed_products


# -- parsing ---------------------------------------------------------------


def test_a_two_sided_range_parses():
    assert parse_range(">= 1.0.0, < 2.0.0") == [(">=", "1.0.0"), ("<", "2.0.0")]


def test_a_star_means_everything():
    assert parse_range("*") == [(">=", "0")]


def test_garbage_is_dropped_rather_than_guessed():
    assert parse_range("some versions") == []


def test_an_empty_range_parses_to_nothing():
    assert parse_range("") == []


# -- comparison ------------------------------------------------------------


def test_a_version_inside_the_range():
    assert in_range("1.5.0", parse_range(">= 1.0.0, < 2.0.0")) is True


def test_the_upper_bound_is_excluded():
    assert in_range("2.0.0", parse_range(">= 1.0.0, < 2.0.0")) is False


def test_the_lower_bound_is_included():
    assert in_range("1.0.0", parse_range(">= 1.0.0, < 2.0.0")) is True


def test_patch_numbers_compare_numerically():
    """2.0.10 is above 2.0.9, which string comparison gets wrong."""
    assert in_range("2.0.10", parse_range(">= 2.0.9, < 2.1.0")) is True


def test_an_empty_comparator_list_matches_nothing():
    assert in_range("1.0.0", []) is False


# -- unfixed detection -----------------------------------------------------


def _adv(products, severity=Severity.HIGH):
    return Advisory(ident="CVE-2026-1", summary="s", severity=severity, products=products)


def test_a_product_with_no_patched_version_is_unfixed():
    got = unfixed_products(_adv([{
        "vendor": "npm", "product": "left-pad",
        "version": ">= 1.0.0, < 2.0.0", "first_patched": None, "vulnerable": True,
    }]))
    assert len(got) == 1
    assert got[0].package == "left-pad"
    assert got[0].ecosystem == "npm"


def test_a_product_with_a_patched_version_is_not_reported():
    got = unfixed_products(_adv([{
        "vendor": "npm", "product": "left-pad",
        "version": ">= 1.0.0, < 2.0.0", "first_patched": "2.0.0", "vulnerable": True,
    }]))
    assert got == []


def test_a_product_marked_not_vulnerable_is_ignored():
    got = unfixed_products(_adv([{
        "vendor": "npm", "product": "x",
        "version": ">= 1.0.0", "first_patched": None, "vulnerable": False,
    }]))
    assert got == []


def test_a_product_without_a_parseable_range_is_ignored():
    got = unfixed_products(_adv([{
        "vendor": "npm", "product": "x", "version": "", "first_patched": None,
    }]))
    assert got == []


def test_collect_sorts_worst_first():
    critical = _adv([{"vendor": "npm", "product": "a", "version": ">= 1.0.0",
                      "first_patched": None, "vulnerable": True}], Severity.CRITICAL)
    critical.ident = "CVE-2026-2"
    low = _adv([{"vendor": "npm", "product": "b", "version": ">= 1.0.0",
                 "first_patched": None, "vulnerable": True}], Severity.LOW)
    low.ident = "CVE-2026-3"
    got = collect([low, critical])
    assert [p.advisory_id for p in got] == ["CVE-2026-2", "CVE-2026-3"]
