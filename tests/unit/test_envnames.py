"""A hostname is a hint about the environment, never a finding.

7.7% of the scoped assets examined carried a test or acceptance marker in the name,
and the acceptance tier is where one programme's live API turned up after three
rounds of finding nothing on production. The marker decides where to look; it says
nothing on its own.
"""

from __future__ import annotations

import pytest

from kataha.services.envnames import classify_name, summarise


@pytest.mark.parametrize(
    "name",
    [
        "api-accpt.portofantwerp.com",
        "register-accpt.portofantwerpbruges.com",
        "notula-accpt.portofantwerpbruges.com",
        "webapps-test.portofantwerpbruges.com/xui",
        "stage.example.com",
        "uat.onevasco.com",
        "qa.example.com",
        "portal.preprod.example.com",
    ],
)
def test_an_acceptance_name_is_recognised(name):
    assert classify_name(name).marker == "acceptance"


@pytest.mark.parametrize(
    "name",
    ["backoffice.lansweeper.com", "manager.infomaniak.com/v3/*", "hac.example.com"],
)
def test_an_administrative_name_is_recognised(name):
    assert classify_name(name).marker == "admin"


@pytest.mark.parametrize("name", ["mail.infomaniak.com", "jenkins.example.com"])
def test_an_infrastructure_name_is_recognised(name):
    assert classify_name(name).marker == "infrastructure"


def test_a_plain_name_carries_no_marker():
    assert classify_name("www.superdrug.com").marker == ""


def test_a_word_containing_the_marker_is_not_the_marker():
    """'testimony.example.com' is not a test environment."""
    assert classify_name("testimony.example.com").marker == ""


def test_the_summary_counts_and_shares():
    names = [
        "api-accpt.example.com",
        "www.example.com",
        "uat.example.com",
        "www.other.com",
    ]
    data = summarise(names)
    assert data["assets"] == 4
    assert data["marked"] == 2
    assert data["share"] == 50.0
    assert data["kinds"]["acceptance"] == 2


def test_an_empty_list_does_not_divide_by_zero():
    data = summarise([])
    assert data["share"] == 0.0
    assert data["marked"] == 0
