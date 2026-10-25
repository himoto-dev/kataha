"""Version comparison: the v prefix must not outrank every number.

The first version of _key split "v1.4.7" into the non-numeric chunk "v1", which
sorted above every numeric chunk. Every v-prefixed release therefore compared as
newer than every plain one, and in_range answered "yes" to bounds it was nowhere
near: 21 of 24 "still vulnerable" claims came from that single bug.
"""

from __future__ import annotations

from kataha.services.versions import _key, in_range, parse_range


def test_a_v_prefix_compares_as_the_same_version():
    assert _key("v1.4.7") == _key("1.4.7")


def test_a_v_prefixed_version_below_the_bound_is_out_of_range():
    assert in_range("v1.4.7", parse_range(">= 1.8.0")) is False


def test_a_v_prefixed_version_above_the_bound_is_in_range():
    assert in_range("v1.9.0", parse_range(">= 1.8.0")) is True


def test_a_mixed_pair_compares_correctly():
    assert in_range("1.9.0", parse_range(">= v1.8.0")) is True
    assert in_range("v1.7.0", parse_range(">= 1.8.0")) is False


def test_a_prerelease_sorts_below_its_release():
    assert in_range("1.2.0-rc.1", parse_range("< 1.2.0")) is True
    assert in_range("1.2.0", parse_range("< 1.2.0")) is False


def test_dot_separated_numbers_still_compare_numerically():
    assert in_range("2.0.10", parse_range(">= 2.0.9")) is True


def test_the_upper_bound_is_still_exclusive():
    assert in_range("2.0.0", parse_range(">= 1.0.0, < 2.0.0")) is False
