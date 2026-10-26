"""A probe that carries a payload must never carry a weapon.

The difference is measurable: an inert marker surrounded by metacharacters asks how
the target treats metacharacters, while a live script tag asks the target to run
one. is_inert exists so the first cannot drift into the second, and it is tested
rather than trusted.
"""

from __future__ import annotations

from kataha.services.payloads import (
    analyse,
    is_inert,
    judge_redirect,
    marker,
    marker_url,
)


def test_a_marker_is_unique_per_call():
    assert marker() != marker()
    assert len(marker()) == len("kataha") + 12


def test_a_verbatim_reflection_is_reported_as_unencoded():
    body = "<p>you searched for <abcd1234></p>"
    result = analyse("q", body, "abcd1234")
    assert result.seen is True
    assert result.encoded is False
    assert result.unencoded is True


def test_an_encoded_reflection_is_not_a_finding():
    """The brackets are what get escaped; the token itself is alphanumeric."""
    body = "<p>you searched for &lt;abcd1234&gt;</p>"
    result = analyse("q", body, "abcd1234")
    assert result.seen is True
    assert result.encoded is True
    assert result.unencoded is False


def test_an_absent_marker_is_not_a_finding():
    result = analyse("q", "<p>nothing here</p>", "abcd1234")
    assert result.seen is False
    assert result.unencoded is False


def test_the_context_is_named_for_an_attribute_sink():
    body = chr(60) + "a href=" + chr(34) + chr(60) + "abcd1234" + chr(62) + chr(34) + chr(62) + "x" + chr(60) + "/a" + chr(62)
    result = analyse("q", body, "abcd1234")
    assert result.context == "attribute_url"


def test_the_context_is_named_for_a_text_sink():
    """A closing tag after the marker does not make the sink markup."""
    body = "<p>see <abcd1234> here</p>"
    result = analyse("q", body, "abcd1234")
    assert result.context == "text"


def test_a_redirect_to_the_same_origin_is_not_offsite():
    result = judge_redirect("next", "/x", "https://a.example/x", "https://a.example")
    assert result.offsite is False


def test_a_redirect_carrying_the_marker_host_is_offsite():
    result = judge_redirect("next", "https://abcd1234.invalid/redirected",
                            "https://abcd1234.invalid/redirected", "https://a.example")
    assert result.offsite is True


def test_the_sites_own_apex_is_not_an_open_redirect():
    """app.basecamp.com redirects to basecamp.com whatever you pass it.

    Seven parameters were reported offsite in one run because the judge compared
    against the request origin instead of the marker the probe actually sent.
    """
    result = judge_redirect("next", "https://abcd1234.invalid/redirected",
                            "https://basecamp.com/", "https://app.basecamp.com")
    assert result.offsite is False


def test_a_protocol_relative_redirect_carrying_the_marker_is_offsite():
    result = judge_redirect("next", "https://abcd1234.invalid/redirected",
                            "//abcd1234.invalid/redirected", "https://a.example")
    assert result.offsite is True


def test_an_empty_location_is_not_a_redirect():
    result = judge_redirect("next", "/x", "", "https://a.example")
    assert result.offsite is False


def test_the_marker_url_points_outside_the_target():
    url = marker_url("abcd1234")
    assert url.startswith("https://abcd1234")
    assert url.endswith(".invalid/redirected")


def test_an_inert_payload_is_inert():
    assert is_inert("<b>kataha1234</b>") is True
    assert is_inert("kataha1234") is True


def test_a_live_payload_is_refused():
    for value in ("<script>alert(1)</script>", "javascript:alert(1)",
                  "x onerror=alert(1)", "1 UNION SELECT 1", "sleep(5)",
                  "../../etc/passwd"):
        assert is_inert(value) is False, value
