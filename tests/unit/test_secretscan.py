"""Seventy-five secret-like matches that were all CSS class names.

A 19.8 MB map produced 75 hits on a pattern that accepted the word token followed by
a colon and a quoted string. Every one was a monaco-editor highlighting rule.
Reporting them would have been a different mistake from the ones this project has
been finding, but the same family.

The strict pass leaves four candidates in the same map, three of them 32-character
Amplitude keys under a path named AmplitudeConstant.
"""

from __future__ import annotations

import json

import pytest

from kataha.services.secretscan import (
    Candidate,
    looks_like_credential,
    scan_map,
    summarise,
)


@pytest.mark.parametrize(
    "value",
    [
        "variable.predefined",
        "delimiter.html",
        "tag.class.name",
        "attribute.name",
        "your-api-key-here",
        "undefined",
        "null",
        "short",
    ],
)
def test_a_label_or_placeholder_is_not_a_credential(value):
    assert looks_like_credential(value) is False


@pytest.mark.parametrize(
    "value",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "sk_live_4eC39HqLyjWDarjtT1zdp7dc",
        "AIzaSyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY",
        "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
        "ca3f1b2c3d4e5f60718293a4b5c6d7e8",
    ],
)
def test_an_opaque_body_is_a_candidate(value):
    assert looks_like_credential(value) is True


def _map(sources, contents):
    return json.dumps({"sources": sources, "sourcesContent": contents})


def test_a_map_with_only_theme_classes_yields_nothing():
    payload = _map(["themes.js"], [
        "token: \"variable.predefined\"; delimiter: \"delimiter.html\""
    ])
    assert scan_map(payload) == []


def test_a_map_with_an_embedded_key_yields_it():
    source = (
        "export const platform_production_api_key = "
        + '"ca3f1b2c3d4e5f60718293a4b5c6d7e8";'
    )
    found = scan_map(_map(["AmplitudeConstant.js"], [source]))
    assert len(found) == 1
    assert found[0].key == "platform_production_api_key"
    assert found[0].length == 32


def test_the_candidate_keeps_only_a_prefix_never_the_value():
    source = 'api_key = "ca3f1b2c3d4e5f60718293a4b5c6d7e8";'
    found = scan_map(_map(["a.js"], [source]))[0]
    assert found.prefix == "ca3f"
    assert not hasattr(found, "value")


def test_vendor_sources_are_counted_apart():
    vendor = Candidate(source="node_modules/x/a.js", key="api_key", length=20, prefix="abcd")
    app = Candidate(source="src/config.js", key="api_key", length=20, prefix="abcd")
    data = summarise([vendor, app])
    assert data["candidates"] == 2
    assert data["in_vendor"] == 1
    assert data["in_app"] == 1


def test_a_truncated_map_is_not_a_crash():
    assert scan_map('{"sources":["a"],"sourcesContent":["tok') == []


def test_an_upper_case_constant_is_found():
    """The Coveo keys are PLATFORM_PRODUCTION_API_KEY, not platform_production_api_key.

    A reproduction script written in lower case found nothing and looked like a
    refutation of the finding. The scanner was right; the script was wrong.
    """
    source = "var PLATFORM_PRODUCTION_API_KEY = 'ca3fa6dad2eedb6588d222ba9ac951ec';"
    found = scan_map(_map(["AmplitudeConstant.js"], [source]))
    assert len(found) == 1
    assert found[0].key == "platform_production_api_key"
    assert found[0].prefix == "ca3f"


def test_the_key_name_is_normalised_to_lower_case_for_reporting():
    source = "const PLATFORM_DEV_API_KEY = '4da23bb5da35c67ae251db13bfa0ba44';"
    found = scan_map(_map(["a.js"], [source]))
    assert found[0].key == "platform_dev_api_key"


@pytest.mark.parametrize(
    "value",
    [
        "The new password must not be the same as the old one",
        "Uusi salasana ei voi olla sama kuin vanha",
        chr(228) + chr(228) + chr(228) + "1",
    ],
)
def test_a_sentence_is_not_a_credential(value):
    """A translation string carries a space; a key does not."""
    assert looks_like_credential(value) is False


def test_the_prose_guard_does_not_reject_a_real_key():
    assert looks_like_credential("ca3fa6dad2eedb6588d222ba9ac951ec") is True
