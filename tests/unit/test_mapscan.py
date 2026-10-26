"""A source map is only worth fetching once, and only for its own codes.

The end-to-end path was stitched by hand for two rounds: the sweep recorded a map as
a hit, and a separate script fetched it and looked inside. Wiring the two together
revealed that the map is worth fetching only when the caller asks, because most maps
are vendored bundles carrying a library's own placeholder strings.
"""

from __future__ import annotations

import json

from kataha.services.disclosure import Hit, scan_source_maps

COVEO_LIKE = {
    "sources": ["../../core/tracking/dist/constants/AmplitudeConstant.js"],
    "sourcesContent": [
        "var PLATFORM_PRODUCTION_API_KEY = 'ca3fa6dad2eedb6588d222ba9ac951ec';"
    ],
}
VENDOR_ONLY = {
    "sources": ["node_modules/@amplitude/analytics-core/types/messages.js"],
    "sourcesContent": ['const invalid_api_key = "Invalid API key provided";'],
}


def _hit(path: str = "/a.js.map") -> Hit:
    return Hit(host="h.example", path=path, kind="source_map", status=200,
               bytes_read=1000, severity="low")


def _fake_fetch(payloads):
    def _fetch(host, path, limit=20000, timeout=20.0, user_agent=None):
        body = payloads.get(path)
        if body is None:
            return (404, "", {}, "")
        return (200, json.dumps(body), {}, "")

    return _fetch


def test_an_application_key_is_returned(monkeypatch):
    monkeypatch.setattr("kataha.services.disclosure._fetch",
                        _fake_fetch({"/a.js.map": COVEO_LIKE}))
    found = scan_source_maps([_hit()])
    assert [c.key for c in found] == ["platform_production_api_key"]
    assert found[0].is_vendor is False


def test_a_vendor_placeholder_is_still_marked_as_vendor(monkeypatch):
    monkeypatch.setattr("kataha.services.disclosure._fetch",
                        _fake_fetch({"/a.js.map": VENDOR_ONLY}))
    found = scan_source_maps([_hit()])
    assert all(c.is_vendor for c in found)


def test_a_hit_that_is_not_a_map_is_skipped(monkeypatch):
    calls = []

    def _fetch(host, path, limit=20000, timeout=20.0, user_agent=None):
        calls.append(path)
        return (200, "{}", {}, "")

    monkeypatch.setattr("kataha.services.disclosure._fetch", _fetch)
    other = Hit(host="h", path="/config.json", kind="framework_config", status=200,
                bytes_read=10, severity="low")
    assert scan_source_maps([other]) == []
    assert calls == []


def test_a_map_that_cannot_be_fetched_is_skipped(monkeypatch):
    monkeypatch.setattr("kataha.services.disclosure._fetch",
                        _fake_fetch({}))
    assert scan_source_maps([_hit()]) == []


def test_the_source_carries_the_host_it_came_from(monkeypatch):
    monkeypatch.setattr("kataha.services.disclosure._fetch",
                        _fake_fetch({"/a.js.map": COVEO_LIKE}))
    found = scan_source_maps([_hit()])
    assert "@ h.example/a.js.map" in found[0].source
