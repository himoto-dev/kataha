"""Version lookup must ignore the v prefix, because registries disagree about it.

The Go proxy reports v4.16.1 while an advisory writes 4.16.1. An exact match found
nothing, which the sweep reported as "no previous release exists" for 21 advisories
-- a lookup failure dressed as a fact about the registry.
"""

from __future__ import annotations

from kataha.services.artifactdiff import previous_version


def test_a_v_prefixed_list_matches_a_plain_claim():
    versions = ["v4.16.0", "v4.16.1", "v4.16.2"]
    assert previous_version(versions, "4.16.1") == "v4.16.0"


def test_a_plain_list_matches_a_v_prefixed_claim():
    versions = ["4.16.0", "4.16.1"]
    assert previous_version(versions, "v4.16.1") == "4.16.0"


def test_the_original_spelling_is_returned():
    """The caller feeds this straight back to the registry, so keep its spelling."""
    versions = ["v9.0.0", "v9.1.0"]
    assert previous_version(versions, "9.1.0") == "v9.0.0"


def test_an_absent_version_is_still_none():
    assert previous_version(["v1.0.0", "v1.1.0"], "9.9.9") is None


def test_the_first_release_has_no_previous():
    assert previous_version(["v1.0.0", "v1.1.0"], "1.0.0") is None
