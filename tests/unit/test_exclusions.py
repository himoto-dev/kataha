"""A sweep must not be able to include a programme it is forbidden to touch."""

from kataha.core import exclusions

def test_vfs_global_is_excluded():
    assert exclusions.is_excluded("vfs-global-bug-bounty-program")

def test_ezviz_is_excluded():
    assert exclusions.is_excluded("ezviz-bug-bounty-program")

def test_an_ordinary_programme_is_not_excluded():
    assert not exclusions.is_excluded("infomaniak-bug-bounty-program")

def test_the_reason_names_the_prohibition():
    ex = exclusions.exclusion_for("vfs-global-bug-bounty-program")
    assert "automated scanners" in ex.reason

def test_no_exclusion_does_not_claim_the_policy_was_read():
    # The docstring says None means "no exclusion recorded", not "policy read".
    assert exclusions.exclusion_for("something-unheard-of") is None

def test_filter_drops_the_excluded_rows_and_keeps_the_rest():
    rows = [
        {"program": "vfs-global-bug-bounty-program", "scope": "a"},
        {"program": "infomaniak-bug-bounty-program", "scope": "b"},
        {"program": "ezviz-bug-bounty-program", "scope": "c"},
    ]
    kept, dropped = exclusions.filter_excluded(rows)
    assert [r["scope"] for r in kept] == ["b"]
    assert len(dropped) == 2
