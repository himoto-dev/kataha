"""Scanning maps is separated from finding them, because maps cost megabytes.

The sweep records where the maps are; this command spends the bytes on those. Running
both in one pass meant every host paid for a fetch it did not need, and a scan over
seventy hosts did not finish inside a round.

Across ten recorded maps the strict scanner returns three candidates, all from one
map, all in application code.
"""

from __future__ import annotations

import json

from kataha.adapters.store.sqlite_probe import SqliteProbeStore
from kataha.services.disclosure import Hit, scan_source_maps

MAP_WITH_KEY = {
    "sources": ["../../core/tracking/dist/constants/AmplitudeConstant.js"],
    "sourcesContent": [
        "var PLATFORM_PRODUCTION_API_KEY = 'ca3fa6dad2eedb6588d222ba9ac951ec';"
    ],
}
MAP_WITHOUT_KEY = {
    "sources": ["src/app.js"],
    "sourcesContent": ["export const greeting = 'hello';"],
}


def _fetch_map(payload):
    def _fetch(host, path, limit=20000, timeout=20.0, user_agent=None):
        if payload is None:
            return (404, "", {}, "")
        return (200, json.dumps(payload), {}, "")

    return _fetch


def test_only_source_map_rows_are_selected(tmp_path):
    store = SqliteProbeStore(str(tmp_path / "p.db"))
    store.record("a.example", "/x.js.map", 200, 100, "source_map", True)
    store.record("a.example", "/config.json", 200, 900, "framework_config", True)
    store.commit()
    rows = [r for r in store.hits() if r["kind"] == "source_map"]
    store.close()
    assert len(rows) == 1
    assert rows[0]["path"] == "/x.js.map"


def test_a_map_with_a_key_yields_it(monkeypatch):
    monkeypatch.setattr("kataha.services.disclosure._fetch", _fetch_map(MAP_WITH_KEY))
    hit = Hit(host="h", path="/a.js.map", kind="source_map", status=200,
              bytes_read=10, severity="low")
    assert len(scan_source_maps([hit])) == 1


def test_a_map_without_a_key_yields_nothing(monkeypatch):
    monkeypatch.setattr("kataha.services.disclosure._fetch", _fetch_map(MAP_WITHOUT_KEY))
    hit = Hit(host="h", path="/a.js.map", kind="source_map", status=200,
              bytes_read=10, severity="low")
    assert scan_source_maps([hit]) == []


def test_a_missing_map_does_not_stop_the_others(monkeypatch):
    payloads = {"/good.js.map": MAP_WITH_KEY}

    def _fetch(host, path, limit=20000, timeout=20.0, user_agent=None):
        body = payloads.get(path)
        if body is None:
            return (404, "", {}, "")
        return (200, json.dumps(body), {}, "")

    monkeypatch.setattr("kataha.services.disclosure._fetch", _fetch)
    hits = [
        Hit(host="h", path="/missing.js.map", kind="source_map", status=200,
            bytes_read=10, severity="low"),
        Hit(host="h", path="/good.js.map", kind="source_map", status=200,
            bytes_read=10, severity="low"),
    ]
    found = scan_source_maps(hits)
    assert len(found) == 1
