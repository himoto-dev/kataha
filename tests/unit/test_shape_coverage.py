"""No kind may be added without a shape rule.

Four false-positive classes in this sweep came from a kind that accepted anything:

* framework_config accepted any body starting with "<"
* meta accepted anything at all, so every single-page shell looked like a file
* source_map rejected a real map for being larger than the fetch limit
* debug_endpoint was never checked, so a SAML handoff page looked like an actuator

The guard is a set, and this test fails when the two lists drift apart.
"""

from __future__ import annotations

import pytest

from kataha.services.disclosure import SHAPE_CHECKED, WEIGHT, looks_like


def test_every_weighted_kind_has_a_shape_check():
    assert set(WEIGHT) <= set(SHAPE_CHECKED), sorted(set(WEIGHT) - set(SHAPE_CHECKED))


def test_no_shape_check_exists_for_a_kind_nobody_weights():
    """A rule for a kind that is never emitted is dead code."""
    assert set(SHAPE_CHECKED) <= set(WEIGHT), sorted(set(SHAPE_CHECKED) - set(WEIGHT))


@pytest.mark.parametrize(
    "kind,body,path",
    [
        ("meta", "<!DOCTYPE html><html>", "/robots.txt"),
        ("meta", "<!DOCTYPE html><html>", "/sitemap.xml"),
        ("framework_config", "<!DOCTYPE html><html>", "/config.json"),
        ("debug_endpoint", "<!DOCTYPE html><html>", "/actuator/env"),
        ("source_map", "<!DOCTYPE html><html>", "/main.js.map"),
        ("env_file", "<!DOCTYPE html><html>", "/.env"),
    ],
)
def test_an_html_shell_is_never_a_hit_for_any_kind(kind, body, path):
    assert looks_like(kind, body, path) is False
