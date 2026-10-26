"""Two shape rules that were too permissive, and one that was too strict.

framework_config accepted any body starting with a less-than sign, so a Next.js shell
served for an unknown path became two configuration-file findings on
myaccount.volkskrant.nl. appsettings.Development.json was classified as meta, which no
shape check ever rejects, so the same page counted again under a second name. And a
3.7 MB source map arrived truncated by the bounded fetch, failed json.loads, and was
rejected -- the one genuine map this sweep has found.
"""

from __future__ import annotations

import pytest

from kataha.services.disclosure import looks_like

HTML = "<!DOCTYPE html><html><head><title>App</title></head></html>"
JSON_CONFIG = chr(123) + '"key": "value"' + chr(125)
JSON_ARRAY = "[1, 2, 3]"
XML_CONFIG = '<?xml version="1.0"?><configuration></configuration>'
XML_SHORT = "<configuration><appSettings/></configuration>"
MAP_TRUNCATED = chr(123) + '"version":3,"file":"main.js","mappings":";AAAA,IAAI'
MAP_NO_MAPPINGS = chr(123) + '"version":3,"file":"a.js"' + chr(125)


@pytest.mark.parametrize("body", [XML_CONFIG, XML_SHORT, JSON_CONFIG, JSON_ARRAY])
def test_a_configuration_document_is_accepted(body):
    assert looks_like("framework_config", body) is True


@pytest.mark.parametrize("body", [HTML, "plain text", ""])
def test_an_html_page_is_not_a_configuration_document(body):
    assert looks_like("framework_config", body) is False


def test_a_truncated_source_map_is_still_a_source_map():
    assert looks_like("source_map", MAP_TRUNCATED) is True


def test_a_json_document_without_mappings_is_not_a_source_map():
    assert looks_like("source_map", MAP_NO_MAPPINGS) is False
