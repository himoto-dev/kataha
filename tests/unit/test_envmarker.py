"""A marker is a whole word. The three false hits are pinned here.

`latest` contains `test`; `internal-error` contains `internal`. Both were reported
as environment-named content before this rule existed, and both were wrong.
"""

from __future__ import annotations

import pytest

from kataha.services.envmarker import MARKERS, markers_in, names_environment, tokens


def test_latest_does_not_name_a_test_environment():
    """The mistake that produced three false positives in one pass."""
    assert markers_in("sp-pane-latest-blog-post") == []
    assert names_environment("sp-pane-latest-blog-post") is False


def test_internal_error_does_not_name_an_environment():
    assert markers_in("sp-page-internal-error") == []


def test_a_real_marker_is_found():
    assert markers_in("gnatta-chatbot-jscript5-uat") == ["uat"]
    assert markers_in("www-qa.wnba.com") == ["qa"]
    assert names_environment("staging.example.com") is True


def test_a_marker_glued_to_letters_is_not_a_marker():
    assert markers_in("contest") == []
    assert markers_in("devastating") == []
    assert markers_in("stagingarea") == []


def test_separators_of_every_kind_split_a_name():
    assert tokens("a-b_c.d/e") == ["a", "b", "c", "d", "e"]
    assert markers_in("api.stage.example") == ["stage"]


def test_a_marker_is_reported_once():
    assert markers_in("uat-uat-uat") == ["uat"]


def test_an_empty_name_names_no_environment():
    assert markers_in("") == []
    assert names_environment("") is False


def test_every_marker_is_lowercase_and_whole():
    for marker in MARKERS:
        assert marker == marker.lower()
        assert marker.isalpha()
