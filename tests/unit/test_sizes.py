"""A size taken at the read cap is a lower bound, and must say so."""

import pytest

from kataha.core.sizes import Size

def test_a_size_below_the_cap_is_a_measurement():
    s = Size(bytes_read=276, cap=20000)
    assert s.measured is True
    assert s.is_lower_bound is False
    assert s.describe() == "276 bytes"

def test_a_size_at_the_cap_is_a_lower_bound():
    # This is the exact case that was recorded as "20000B" for thirteen source maps.
    s = Size(bytes_read=20000, cap=20000)
    assert s.measured is False
    assert s.is_lower_bound is True
    assert "read cap" in s.describe()
    assert "unknown" in s.describe()

def test_one_byte_under_the_cap_is_a_complete_read():
    # Below the cap the read finished, so the number is the file's size. This
    # test was written the other way round first and failed, which is the point:
    # the boundary is "at the cap", not "near it".
    s = Size(bytes_read=19999, cap=20000)
    assert s.is_lower_bound is False
    assert s.measured is True

def test_negative_counts_are_refused():
    with pytest.raises(ValueError):
        Size(bytes_read=-1, cap=20000)

def test_a_zero_cap_is_refused():
    with pytest.raises(ValueError):
        Size(bytes_read=0, cap=0)

def test_describe_never_presents_a_bound_as_a_measurement():
    for read in (20000, 20001, 5_000_000):
        text = Size(bytes_read=read, cap=20000).describe()
        assert ">=" in text, text
