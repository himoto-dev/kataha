"""Policies state requirements as well as prohibitions.

Infomaniak's programme says the User-Agent must be "Infomaniak-YWH-Bugbounty" for
every request. An engine that reads the policy only for what it forbids sent its own
name to every probe -- out of compliance on each one while believing it had checked
the rules.
"""

from __future__ import annotations

import pytest

from kataha.services.policyparse import excluded_classes, is_excluded, required_user_agent


def test_a_quoted_mandate_is_read():
    policy = (
        "Your **User-Agent** header must be set to "
        + chr(96) + "Infomaniak-YWH-Bugbounty" + chr(96)
        + " for all your requests."
    )
    assert required_user_agent(policy) == "Infomaniak-YWH-Bugbounty"


def test_a_single_quoted_mandate_is_read():
    assert required_user_agent("Please set the User-Agent to 'Acme-Researcher-1.0'.") == (
        "Acme-Researcher-1.0"
    )


def test_silence_is_none_not_any_value():
    assert required_user_agent("Do not use automated scanners.") is None
    assert required_user_agent("") is None


def test_naming_security_headers_as_out_of_scope_is_read():
    policy = "Out of scope: missing security headers, best practice issues."
    found = excluded_classes(policy)
    assert "missing_security_headers" in found
    assert "best_practice" in found


def test_cookie_flag_exclusions_are_read():
    assert "cookie_flags" in excluded_classes("We do not accept cookie flag reports.")


def test_a_silent_policy_excludes_nothing():
    """Empty is not permission, and it is not exclusion either -- it is silence."""
    assert excluded_classes("") == set()
    assert excluded_classes("Report anything you find.") == set()


def test_is_excluded_is_the_named_class_only():
    policy = "Out of scope: clickjacking."
    assert is_excluded("clickjacking", policy) is True
    assert is_excluded("missing_security_headers", policy) is False
