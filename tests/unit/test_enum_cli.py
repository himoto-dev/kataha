"""Apex derivation: what the declared assets actually let us enumerate."""

from __future__ import annotations

from kataha.cli.cmd_enum import apex_of
from kataha.ports.platform import Asset


def _asset(identifier, kind):
    return Asset(
        platform="hackerone",
        handle="prog",
        identifier=identifier,
        asset_type=kind,
    )


def test_a_wildcard_yields_its_apex():
    assert apex_of(_asset("*.example.com", "wildcard")) == "example.com"


def test_a_url_is_reduced_to_the_last_two_labels():
    assert apex_of(_asset("https://app.example.co.uk/x", "url")) == "co.uk"


def test_an_exclusion_yields_nothing():
    """Enumerating a name the programme excluded is the one unrecoverable mistake."""
    assert apex_of(_asset("*.example.com", "wildcard_exclusion")) == ""


def test_a_source_code_asset_yields_nothing():
    assert apex_of(_asset("https://github.com/a/b", "source_code")) == ""


def test_a_bare_hostname_without_a_dot_yields_nothing():
    assert apex_of(_asset("localhost", "url")) == ""


def test_a_url_without_a_scheme_is_handled():
    assert apex_of(_asset("example.com/path", "website")) == "example.com"


def test_a_star_prefix_is_stripped():
    assert apex_of(_asset("*.sub.example.com", "wildcard")) == "example.com"
