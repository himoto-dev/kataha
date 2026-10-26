"""Read the map a bundle names, and still try the one it does not.

Three live bundles -- superdrug.mobile, hyves.nl and my.account.posti.fi -- carried no
sourceMappingURL comment, and all three of their maps were found by appending .map to
the script URL. A change that trusted the comment alone would have found none of them.

So the comment is used when it exists, because it is a fact rather than a guess, and
the derived guess is still tried when it does not.
"""

from __future__ import annotations

import pytest

from kataha.services.disclosure import source_mapping_url

COMMENT = "var x = 1;\n//# sourceMappingURL=main.9e8a61d7.js.map"


def test_a_relative_name_is_returned_as_written():
    assert source_mapping_url(COMMENT) == "main.9e8a61d7.js.map"


def test_an_absolute_path_is_returned_as_written():
    body = "var x = 1;\n//# sourceMappingURL=/assets/app.js.map"
    assert source_mapping_url(body) == "/assets/app.js.map"


def test_an_inline_map_is_named_as_such():
    body = "var x = 1;\n//# sourceMappingURL=data:application/json;base64,AAA"
    assert source_mapping_url(body) == "inline"


def test_a_bundle_without_the_comment_names_nothing():
    """Absence is absence; the caller falls back to the derived name."""
    assert source_mapping_url("var x = 1;") == ""
    assert source_mapping_url("") == ""


def test_the_comment_is_looked_for_only_at_the_end():
    """A bundle's first 2 KB may mention the string in a string literal."""
    body = 'var hint = "sourceMappingURL=not-really.js.map";' + ("x" * 4000)
    assert source_mapping_url(body) == ""
