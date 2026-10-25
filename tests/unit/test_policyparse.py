"""Reading a policy the way it is written: prohibitions and rate caps."""

from __future__ import annotations

import pytest

from kataha.services.policyparse import facts, prohibitions, rate_limit


def test_excessive_traffic_is_a_prohibition():
    """The phrasing programmes actually use, not the one a tool hopes for."""
    text = ("This also includes automated testing that generates excessive "
            "traffic or may impair service availability.")
    assert "excessive_load" in prohibitions(text)


def test_a_scanner_ban_is_a_prohibition():
    assert "automated_scanning" in prohibitions("No automated scanning is permitted.")


def test_scanner_output_only_is_not_a_scanner_ban():
    """omarchy rejects scanner *output*, which does not forbid measuring."""
    text = ("Reports that consist solely of automated scanner output, AI-generated "
            "findings without manual verification, or theoretical issues")
    assert "automated_scanning" not in prohibitions(text)


def test_denial_of_service_is_recognised():
    assert "denial_of_service" in prohibitions("Denial of service is out of scope.")


def test_social_engineering_is_recognised():
    assert "social_engineering" in prohibitions("Social engineering of any kind.")


def test_a_clean_policy_has_no_clauses():
    assert prohibitions("Send us your findings at security@example.com.") == []


# -- rate limits -----------------------------------------------------------


@pytest.mark.parametrize("text,expected", [
    ("Security scanners: cap at **5 queries per second**.", 5.0),
    ("Limit to 2 requests per second.", 2.0),
    ("no more than 10 queries per second", 10.0),
    ("Please stay under 1 rps", 1.0),
    ("throttle to 0.5 qps", 0.5),
])
def test_rate_caps_are_extracted(text, expected):
    assert rate_limit(text) == expected


def test_the_strictest_cap_wins():
    text = "No more than 10 requests per second. Scanners: cap at 2 queries per second."
    assert rate_limit(text) == 2.0


def test_no_cap_is_none():
    assert rate_limit("Report bugs responsibly.") is None


def test_an_absurd_number_is_ignored():
    """A year in a URL must not be read as a rate."""
    assert rate_limit("Established 2013 requests per second of nothing") is None


# -- aggregate -------------------------------------------------------------


def test_excessive_load_alone_does_not_forbid_scanning():
    f = facts("Automated testing that generates excessive traffic is not allowed.")
    assert f.forbids_automation is False
    assert any("429" in n for n in f.notes)


def test_a_scanner_ban_forbids_automation():
    assert facts("No automated scanners.").forbids_automation is True


def test_vercel_style_policy_yields_a_rate_and_no_ban():
    f = facts("Security scanners against Vercel-operated endpoints: cap at "
              "**5 queries per second**.")
    assert f.forbids_automation is False
    assert f.rate_limit_rps == 5.0
