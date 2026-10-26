"""Recover the routes a front end uses, from the source it was built from.

A minified bundle does not name its routes. The map does: my.account.posti.fi
shipped 53 application paths and three of them answered with a 405 that proved
they exist. That is the only route discovery in this project that produces live
endpoints rather than guesses.

The filters matter more than the extraction. Vendor code contributes thousands of
paths belonging to libraries, and an asset path is not an endpoint. Both are
removed before a single request is spent.
"""

from __future__ import annotations

from kataha.services.endpoints import Endpoint, extract, summarise

APP = "webpack:///./src/api/client.js"
VENDOR = "node_modules/axios/lib/core/x.js"


def _q(mark: str) -> str:
    """A JavaScript string holding /api/users, quoted with the given mark."""
    return "const u = " + mark + "/api/users" + mark + ";"


def test_a_path_in_double_quotes_is_found():
    found = extract([APP], [_q(chr(34))])
    assert [e.path for e in found] == ["/api/users"]


def test_a_path_in_single_quotes_is_found():
    found = extract([APP], [_q(chr(39))])
    assert [e.path for e in found] == ["/api/users"]


def test_a_path_in_backticks_is_found():
    found = extract([APP], [_q(chr(96))])
    assert [e.path for e in found] == ["/api/users"]


def test_an_asset_path_is_not_an_endpoint():
    body = " const i = " + chr(34) + "/assets/logo.png" + chr(34) + ";"
    assert extract([APP], [body]) == []


def test_a_bare_api_segment_is_not_worth_a_request():
    body = "x(" + chr(34) + "/api" + chr(34) + ")"
    assert extract([APP], [body]) == []


def test_a_vendor_path_is_flagged_rather_than_dropped():
    body = "x(" + chr(34) + "/api/things" + chr(34) + ")"
    found = extract([VENDOR], [body])
    assert len(found) == 1
    assert found[0].from_vendor is True


def test_an_application_sighting_outranks_a_vendor_sighting():
    body = (
        "a(" + chr(34) + "/api/things" + chr(34) + ")"
        + "b(" + chr(34) + "/api/things" + chr(34) + ")"
    )
    found = extract([VENDOR, APP], [body, body])
    matched = [e for e in found if e.path == "/api/things"]
    assert len(matched) == 1
    assert matched[0].from_vendor is False


def test_duplicates_collapse():
    body = _q(chr(34)) + _q(chr(34))
    assert len(extract([APP], [body])) == 1


def test_the_result_is_bounded():
    bodies = ["x(" + chr(34) + "/api/p" + str(i) + chr(34) + ")" for i in range(30)]
    assert len(extract([APP] * 30, bodies, limit=5)) == 5


def test_application_paths_sort_before_vendor_ones():
    app_body = "x(" + chr(34) + "/api/app" + chr(34) + ")"
    vendor_body = "x(" + chr(34) + "/api/vnd" + chr(34) + ")"
    found = extract([APP, VENDOR], [app_body, vendor_body])
    assert [e.from_vendor for e in found] == [False, True]


def test_the_summary_counts_what_was_found():
    app_body = "x(" + chr(34) + "/api/app" + chr(34) + ")"
    vendor_body = "x(" + chr(34) + "/vnd/thing" + chr(34) + ")"
    data = summarise(extract([APP, VENDOR], [app_body, vendor_body]))
    assert data["paths"] == 2
    assert data["in_app"] == 1
    assert data["in_vendor"] == 1
    assert data["api_prefixed"] == 1


def test_an_empty_map_yields_nothing():
    assert extract([], []) == []
    assert summarise([]) == {
        "paths": 0, "in_app": 0, "in_vendor": 0, "api_prefixed": 0
    }
