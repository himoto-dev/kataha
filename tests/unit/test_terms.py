"""A word search must not match a longer word that contains it."""

import pytest

from kataha.core.terms import Term, select

def test_mali_does_not_match_malicious():
    # The exact query that returned 95 wrong rows.
    term = Term("mali")
    assert term.matches("In mali_kbase_mem.c there is a bug")
    assert not term.matches("a malicious client sent a packet")
    assert not term.matches("Malicious Package in cal_rd")

def test_mali_is_case_insensitive_for_phrases():
    assert Term("mali").matches("The MALI GPU driver")
    assert Term("Mali").matches("the mali gpu driver")

def test_identifier_does_not_match_a_longer_identifier():
    # mali_kbase must not match mali_kbase_foo, because the next character is
    # part of the name.
    term = Term("mali_kbase", identifier=True)
    # The real usage: the identifier is the first segment of a file name.
    assert term.matches("kbase_jd_user_buf_pin_pages of mali_kbase_mem.c")
    assert term.matches("the mali_kbase driver")
    # A letter straight after means a different name, not this one.
    assert not term.matches("mali_kbasex is different")
    # And it must start on a boundary.
    assert not term.matches("x_mali_kbase")

def test_identifier_is_case_sensitive():
    term = Term("mali_kbase", identifier=True)
    assert not term.matches("MALI_KBASE")

def test_kbase_matches_as_an_identifier_only():
    assert Term("Kbase", identifier=True).matches("the Kbase syscall")
    assert not Term("Kbase", identifier=True).matches("Kbasex")

def test_select_filters_rows():
    rows = ["a malicious packet", "the mali driver", "another malicious thing"]
    assert select(rows, Term("mali")) == ["the mali driver"]

def test_empty_term_is_refused():
    with pytest.raises(ValueError, match="empty search term"):
        Term("   ")
