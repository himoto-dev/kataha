"""Survey decides what counts as a target at all.

Programmes list hardware and firmware next to web assets, and an adapter that
defaults unknown types to "url" sends those into a list of things to probe. The
identifier, not the label, decides what can be resolved.
"""

from __future__ import annotations

import pytest

from kataha.services.survey import AssetSurvey, host_of, summarise


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.com", "example.com"),
        ("*.example.com", "example.com"),
        ("https://api.example.com/v1/users", "api.example.com"),
        ("example.com:8443", "example.com"),
        ("EXAMPLE.COM", "example.com"),
    ],
)
def test_a_host_is_extracted_from_every_shape(raw, expected):
    assert host_of(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "notahost",
        "10.0.0.0/8",
        "192.168.1.1",
        "Firmware: Mali Command Stream Frontend (CSF) Firmware",
        "Software: Mali GPU Kernel Driver",
    ],
)
def test_an_identifier_that_is_not_a_name_yields_nothing(raw):
    assert host_of(raw) == ""


def test_an_unresolved_host_is_no_dns_not_an_error():
    s = AssetSurvey(platform="p", program="q", identifier="nonexistent.invalid")
    s.resolves = False
    s.error = "does not resolve"
    assert s.verdict == "no_dns"


def test_a_resolving_host_without_a_response_is_no_http():
    s = AssetSurvey(platform="p", program="q", identifier="example.com")
    s.resolves = True
    assert s.verdict == "no_http"


def test_a_status_makes_it_alive():
    s = AssetSurvey(platform="p", program="q", identifier="example.com")
    s.resolves = True
    s.status = 403
    assert s.verdict == "alive"


def test_the_summary_counts_each_verdict():
    a = AssetSurvey(platform="p", program="q", identifier="a.example")
    a.resolves = True
    a.status = 200
    b = AssetSurvey(platform="p", program="q", identifier="b.example")
    b.resolves = False
    data = summarise([a, b])
    assert data["assets"] == 2
    assert data["alive"] == 1
    assert data["verdicts"]["no_dns"] == 1
