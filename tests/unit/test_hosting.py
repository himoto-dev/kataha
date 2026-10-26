"""Hosting is not the same as a third party.

The first pass treated any canonical name that left the programme's domain as a
third party and produced 11 of 23 hosts. Eight of those were Azure Web Apps, Azure
Front Door and CloudFront serving the programme's own code, including both UAT
deployments; excluding them would have discarded the most interesting targets.

A SaaS product behind a branded CNAME is the opposite case: it looks like the
programme and belongs to somebody else.
"""

from __future__ import annotations

import pytest

from kataha.services.hosting import classify, is_testable, is_third_party, summarise

ROOTS = ("superdrug.com", "savers.co.uk")


def test_a_name_under_the_programme_domain_is_its_own():
    assert classify("api.superdrug.com", "api.superdrug.com", ROOTS) == "own"


@pytest.mark.parametrize(
    "canonical",
    [
        "d2sbntmqjpc1gx.cloudfront.net",
        "waws-prod-hk1-0fe3ec20.sip.p.azurewebsites.net",
        "mr-z02.tm-azurefd.net",
        "d3fzjx1rydinrm.cloudfront.net",
    ],
)
def test_managed_hosting_still_serves_the_programmes_code(canonical):
    kind = classify("x.superdrug.com", canonical, ROOTS)
    assert kind == "managed_hosting"
    assert is_third_party(kind) is False


@pytest.mark.parametrize(
    "canonical",
    ["cname.curedclick.com", "bep.tokywoky.com", "x.pardot.com"],
)
def test_a_saas_product_is_somebody_elses(canonical):
    kind = classify("x.superdrug.com", canonical, ROOTS)
    assert kind == "saas"
    assert is_third_party(kind) is True


def test_an_unrecognised_external_name_is_treated_as_somebody_elses():
    """Unknown means unproven, and unproven is not permission."""
    kind = classify("x.superdrug.com", "random.example.net", ROOTS)
    assert kind == "unknown_host"
    assert is_third_party(kind) is True


def test_an_unresolved_name_is_not_testable_but_is_not_accused_either():
    """Nothing is known about it, so it may not be tested and it is not a third party."""
    kind = classify("x.superdrug.com", "", ROOTS)
    assert kind == "unresolvable"
    assert is_testable(kind) is False
    assert is_third_party(kind) is False


def test_the_summary_counts_what_may_be_tested():
    kinds = {
        "a": "own",
        "b": "managed_hosting",
        "c": "saas",
        "d": "unknown_host",
        "e": "unresolvable",
    }
    data = summarise(kinds)
    assert data["hosts"] == 5
    assert data["testable"] == 2
    assert data["saas"] == 1
