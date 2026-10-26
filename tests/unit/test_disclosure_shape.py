"""A path that answers is not a file that exists.

app.fing.com answered 200 for /web/assets/index-BtEslLIn.js.map with an HTML document.
The path did not match the site's catch-all, so the existence check passed, and the
sweep counted a source map that was really the application's own page. Status and
length both lied; the shape is what tells the truth.
"""

from __future__ import annotations

import pytest

from kataha.services.disclosure import looks_like

SOURCEMAP = '{"version":3,"file":"main.js","mappings":";AAAA","sources":["a.ts"]}'
HTML = "<!DOCTYPE html><html><head><title>App</title></head></html>"


@pytest.mark.parametrize(
    "body,expected",
    [
        (SOURCEMAP, True),
        (HTML, False),
        ("", False),
        ('{"version":3}', False),
        ("not json at all", False),
    ],
)
def test_a_source_map_must_be_json_with_mappings(body, expected):
    assert looks_like("source_map", body) is expected


@pytest.mark.parametrize(
    "body,expected",
    [
        ("REACT_APP_A=/one\nREACT_APP_B=/two", True),
        ("# only a comment", False),
        (HTML, False),
    ],
)
def test_an_env_file_must_hold_assignments(body, expected):
    assert looks_like("env_file", body) is expected


def test_a_git_config_must_hold_a_section_header():
    assert looks_like("git_config", "[core]\n\trepositoryformatversion = 0") is True
    assert looks_like("git_config", "nothing here") is False


def test_a_credential_file_may_be_json_or_ini():
    assert looks_like("credential_file", '{"type":"service_account"}') is True
    assert looks_like("credential_file", "[default]\naws_access_key_id = x") is True
    assert looks_like("credential_file", HTML) is False


def test_a_framework_config_may_be_json_or_xml():
    assert looks_like("framework_config", '{"a":1}') is True
    assert looks_like("framework_config", "<?xml version=\"1.0\"?><configuration/>") is True
    assert looks_like("framework_config", "plain text") is False


def test_an_unknown_kind_is_not_second_guessed():
    """Only the shapes we can check are checked."""
    assert looks_like("meta", "anything at all") is True
