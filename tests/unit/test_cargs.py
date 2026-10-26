"""Arguments split at depth zero, not at the last comma."""

import pytest

from kataha.core import cargs

def test_a_plain_call_splits_into_three():
    assert cargs.split_args("a, b, c") == ["a", "b", "c"]

def test_a_nested_call_stays_one_argument():
    # The exact shape the last-comma split broke on: the size argument is a call.
    got = cargs.split_args("dst, src, size_mul(sizeof(*x), count)")
    assert got == ["dst", "src", "size_mul(sizeof(*x), count)"]

def test_a_comma_inside_a_string_does_not_split():
    assert cargs.split_args('dst, "a, b", len') == ["dst", '"a, b"', "len"]

def test_a_comma_inside_a_char_literal_does_not_split():
    assert cargs.split_args("c, ',', 1") == ["c", "','", "1"]

def test_a_brace_initialiser_stays_one_argument():
    got = cargs.split_args("x, (struct s){ .a = 1, .b = 2 }, y")
    assert got == ["x", "(struct s){ .a = 1, .b = 2 }", "y"]

def test_an_unclosed_bracket_is_refused():
    with pytest.raises(cargs.Unbalanced):
        cargs.split_args("a, (b, c")

def test_a_stray_closer_is_refused():
    with pytest.raises(cargs.Unbalanced):
        cargs.split_args("a, b)")

def test_find_calls_ignores_a_mention_without_parentheses():
    calls = cargs.find_calls("/* memcpy is used here */", ("memcpy",))
    assert calls == []

def test_find_calls_ignores_a_longer_identifier():
    calls = cargs.find_calls("my_memcpy(a, b, c)", ("memcpy",))
    assert calls == []

def test_find_calls_records_the_line_and_arguments():
    src = "int x;\nmemcpy(dst, src, size_mul(n, 4));\n"
    calls = cargs.find_calls(src, ("memcpy",))
    assert len(calls) == 1
    assert calls[0].line == 2
    assert calls[0].args == ("dst", "src", "size_mul(n, 4)")
    assert calls[0].arg(-1) == "size_mul(n, 4)"

def test_find_calls_finds_both_names_in_order():
    src = "copy_from_user(a, b, c); copy_to_user(d, e, f);"
    calls = cargs.find_calls(src, ("copy_from_user", "copy_to_user"))
    assert [c.name for c in calls] == ["copy_from_user", "copy_to_user"]

def test_arg_out_of_range_returns_empty():
    call = cargs.Call(name="f", args=("a",), offset=0, line=1)
    assert call.arg(5) == ""
    assert call.arg(-5) == ""
