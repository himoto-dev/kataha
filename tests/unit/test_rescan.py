"""Re-scan for classes an earlier tool already found once.

Every check reads a body or a header a normal visit already returns. Nothing here
sends a payload, guesses a name, or repeats a request.

The WordPress check is the one that had to be taught a lesson. A page offers the
versions of everything it loads, and only two of those files track the core
release. Reading the rest invented a 2012 WordPress out of a plugin number.
"""

from __future__ import annotations

from kataha.services.rescan import (
    WORDPRESS_FLOOR,
    find_path_disclosure,
    find_stack_trace,
    inspect,
    summarise,
    users_in_json,
    version_tuple,
    wordpress_version,
)


def test_a_core_asset_names_the_core_version():
    body = (
        "<script src=" + chr(34) + "/wp-includes/js/wp-emoji-release.min.js?ver=7.1.3" + chr(34) + "></script>"
    )
    assert wordpress_version(body) == "7.1.3"


def test_a_library_asset_does_not():
    """jquery ships with its own number and says nothing about the release."""
    body = (
        "<script src=" + chr(34) + "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1" + chr(34) + "></script>"
    )
    assert wordpress_version(body) == ""


def test_a_plugin_version_is_not_a_core_version():
    body = (
        "<script src=" + chr(34) + "/wp-content/plugins/x/a.js?ver=3.5.1" + chr(34) + "></script>"
        + "<meta name=" + chr(34) + "generator" + chr(34) + " content=" + chr(34) + "Elementor 4.3.5" + chr(34) + ">"
    )
    assert wordpress_version(body) == ""


def test_the_generator_meta_still_works_when_it_names_wordpress():
    body = "<meta name=" + chr(34) + "generator" + chr(34) + " content=" + chr(34) + "WordPress 5.2.2" + chr(34) + ">"
    assert wordpress_version(body) == "5.2.2"


def test_a_core_below_the_floor_is_medium():
    body = "<meta name=" + chr(34) + "generator" + chr(34) + " content=" + chr(34) + "WordPress 5.2.2" + chr(34) + ">"
    result = inspect("h", 200, {"content-type": "text/html"}, body)
    codes = {o.code: o.severity for o in result.observations}
    assert codes["wordpress_version"] == "medium"


def test_a_core_above_the_floor_is_only_informational():
    body = "<meta name=" + chr(34) + "generator" + chr(34) + " content=" + chr(34) + "WordPress 7.1.3" + chr(34) + ">"
    result = inspect("h", 200, {"content-type": "text/html"}, body)
    assert result.interesting == []


def test_a_plugin_only_page_says_nothing_about_wordpress():
    body = (
        "<script src=" + chr(34) + "/wp-includes/js/jquery/jquery.min.js?ver=3.7.1" + chr(34) + "></script>"
        + "<script src=" + chr(34) + "/wp-content/plugins/x/a.js?ver=3.5.1" + chr(34) + "></script>"
    )
    result = inspect("h", 200, {"content-type": "text/html"}, body)
    assert result.observations == []


def test_a_filesystem_path_is_medium():
    body = "Warning: include(): /var/www/html/wp-config.php on line 12"
    result = inspect("h", 200, {}, body)
    codes = {o.code: o.severity for o in result.observations}
    assert codes["path_disclosure"] == "medium"


def test_a_traceback_is_medium():
    body = "Traceback (most recent call last): File " + chr(34) + "/srv/app/x.py" + chr(34) + ", line 3"
    result = inspect("h", 500, {}, body)
    codes = {o.code: o.severity for o in result.observations}
    assert codes["stack_trace"] == "medium"


def test_an_allow_header_advertising_trace_is_low():
    result = inspect("h", 200, {"allow": "GET, HEAD, TRACE"}, "")
    codes = {o.code: o.severity for o in result.observations}
    assert codes["trace_advertised"] == "low"


def test_a_wildcard_origin_with_credentials_is_low():
    headers = {
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    }
    result = inspect("h", 200, headers, "")
    codes = {o.code: o.severity for o in result.observations}
    assert codes["acao_wildcard_credentials"] == "low"


def test_a_wildcard_origin_without_credentials_is_not_reported():
    result = inspect("h", 200, {"access-control-allow-origin": "*"}, "")
    assert result.observations == []


def test_three_user_shaped_records_are_medium():
    body = '[{"id":1,"email":"a@b"},{"id":2,"email":"c@d"},{"id":3,"email":"e@f"}]'
    result = inspect("h", 200, {"content-type": "application/json"}, body)
    codes = {o.code: o.severity for o in result.observations}
    assert codes["user_enumeration"] == "medium"


def test_two_records_are_not_enough_to_call_it_enumeration():
    body = '[{"id":1,"email":"a@b"},{"id":2,"email":"c@d"}]'
    assert users_in_json(body) == 2
    result = inspect("h", 200, {"content-type": "application/json"}, body)
    assert result.observations == []


def test_a_version_tuple_pads_and_compares():
    assert version_tuple("5.2.2") < WORDPRESS_FLOOR
    assert version_tuple("6.4") == WORDPRESS_FLOOR
    assert version_tuple("7.1.3") > WORDPRESS_FLOOR


def test_a_clean_page_produces_nothing():
    result = inspect("h", 200, {"content-type": "text/html"}, "<html><body>ok</body></html>")
    assert result.observations == []
    assert summarise([result])["interesting"] == 0
