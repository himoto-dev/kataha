"""The notifier must stay quiet unless something happened."""

import pytest

from kataha.services import notify


def test_unknown_kind_is_rejected():
    with pytest.raises(ValueError):
        notify.announce("round-finished", "subject")


def test_an_empty_subject_is_rejected():
    with pytest.raises(ValueError):
        notify.announce("finding", "   ")


def test_the_three_kinds_are_the_documented_ones():
    assert notify.KINDS == ("finding", "submitted", "correction")


def test_a_dry_run_does_not_send():
    assert notify.announce("finding", "subject", "detail", dry_run=True) == -1
